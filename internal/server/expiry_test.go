package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/api/apitest"
	"github.com/dromas-dev/dromas-client/protocol"
)

// stands reads a mailbox's record and the certificate its current statement is
// signed under, nil for the identity.
func (e *env) stands(a protocol.Address) (*Mailbox, *protocol.Certificate) {
	e.t.Helper()
	b, err := e.store.Mailbox(context.Background(), a)
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := protocol.ParseIdentity(b.Identity)
	if err != nil {
		e.t.Fatal(err)
	}
	_, signer, err := protocol.VerifyPrekeyRecord(id, b.Statement, b.Signature, b.Certificate, b.CertificateSig)
	if err != nil {
		e.t.Fatal(err)
	}
	return b, signer.Certificate()
}

// A mailbox's record may go once nothing of the mailbox is valid any more
// (PROTOCOL.md §13): the later of its prekey's last message and the latest
// end of any certificate it took, kept as one date that every registration
// and renewal raises and none lowers.
func TestARecordExpiresWhenNothingOfTheMailboxIsValid(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.MaxCertificateLifetime = protocol.MaxCertificateLifetime // past a prekey's last message
	e := newEnv(t, l)
	now := e.clock.Now()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	b, cert := e.stands(r.id.Address())
	first := b.Prekey.NotAfter.Add(protocol.TTL)
	if !b.Expires.Equal(first) || cert != nil {
		t.Fatalf("an identity-mode registration's record expires %v, want its prekey's last message, %v", b.Expires, first)
	}
	// A prekey that ends early lowers nothing.
	r.prekey(2, now.Add(time.Hour), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	if b, _ = e.stands(r.id.Address()); !b.Expires.Equal(first) {
		t.Fatalf("a renewal with an earlier prekey moves the record's expiry from %v to %v", first, b.Expires)
	}
	// A certificate that ends later raises it to its end.
	r.certified()
	r.prekeyUnder(r.certifyFor(2, l.MaxCertificateLifetime), 3, now.Add(time.Hour), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 200, "")
	b, cert = e.stands(r.id.Address())
	long := cert.NotAfter()
	if !b.Expires.Equal(long) || !long.After(first) {
		t.Fatalf("a renewal under a certificate ending %v leaves the record expiring %v", long, b.Expires)
	}
	// A shorter certificate after it, with a prekey for the full lifetime,
	// keeps the longer one's end: a working key it certified may still
	// register.
	r.prekeyUnder(r.certifyFor(3, l.MaxCertificateLifetime/2), 4, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(4), r.pass(4)), 200, "")
	if b, _ = e.stands(r.id.Address()); !b.Expires.Equal(long) {
		t.Fatalf("a renewal under a shorter certificate moves the record's expiry from %v to %v", long, b.Expires)
	}
	// A prekey whose last message comes later raises it again: late enough
	// that a full prekey's last message is past the long certificate's end,
	// while its record is still kept, under a certificate that ends before
	// that message.
	e.clock.Add(l.MaxCertificateLifetime - protocol.TTL)
	r.prekeyUnder(r.certifyFor(4, protocol.MaxPrekeyLifetime), 5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(5), r.pass(5)), 200, "")
	if b, _ = e.stands(r.id.Address()); !b.Expires.Equal(b.Prekey.NotAfter.Add(protocol.TTL)) || !b.Expires.After(long) {
		t.Fatalf("a renewal whose prekey's last message is %v leaves the record expiring %v", b.Prekey.NotAfter.Add(protocol.TTL), b.Expires)
	}
}

// Once the sweep has deleted a mailbox's record, the mailbox is forgotten: its
// renewal is answered as for no mailbox, and it registers anew, its ACL and its
// account gone with the old one. What its identity revoked stays. A test
// makes the delete the sweep makes.
func TestAForgottenMailboxRegistersAnew(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	e.want(e.do("PUT", r.path("/acl"), aclOf([]string{"*"}, nil), r.pass(1)), 200, "")
	e.want(e.do("PUT", r.path("/revocation"), r.certs(1), ""), 200, "")
	r.prekey(2, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	if err := e.store.DeleteMailbox(ctx, r.id.Address()); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Second) // as the sweep does, which takes a record days after it was made
	e.want(e.do("GET", r.path(""), nil, ""), 404, protocol.CodeMailboxNotFound)
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 404, protocol.CodeMailboxNotFound)
	r.prekey(1, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path(""), r.registration(1), r.pass(1)), 401, protocol.CodeCertificateRevoked) // still held to what its identity revoked
	e.want(e.do("PUT", r.path(""), r.registration(3), r.pass(3)), 201, "")
	if got := e.do("GET", r.path("/acl"), nil, r.pass(3)); got.status != 200 || string(got.body) != `{"allow":["*"],"deny":[]}`+"\n" {
		t.Fatalf("a mailbox registered anew has an ACL: %d %s", got.status, got.body)
	}
	if b := held(t, e.do("GET", r.path(""), nil, "")); b == nil || len(b.RevokedCertificates) == 0 {
		t.Fatal("a mailbox registered anew is read without its identity's revocation of certificates")
	}
}

// The feed's image of a record this process has deleted since, its event
// behind the delete on the feed, brings back nothing: not the record onto
// the view of the address read since, which holds its revocations alone, nor
// its standing. The mailbox registers anew (dromas-dev/dromas-server#169).
func TestALateImageOfADeletedRecordBringsNothingBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, relaxed())
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	now := e.clock.Now()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	e.want(e.do("PUT", r.path("/revocation"), r.certs(1), ""), 200, "")
	// The revocation's echo leaves the record's out-of-line columns
	// unchanged, and memory forgets the address: it is loaded again once the
	// echo has come, before the renewal it would otherwise land after.
	steady(t, e.store, a)
	r.prekey(2, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	late, known := m.Known(a)
	if !known || !late.open() {
		t.Fatalf("the renewed record is not held: %v", late)
	}
	if err := m.DeleteMailbox(ctx, a); err != nil {
		t.Fatal(err)
	}
	e.want(e.do("GET", r.path(""), nil, ""), 404, protocol.CodeMailboxNotFound) // the view read since: revocations alone
	m.apply(Change{Kind: RecordChange, Addr: a, Mailbox: late})
	if b, known := m.Known(a); known && b.open() {
		t.Errorf("the late image brings back the deleted record, serial %d", b.Prekey.Serial)
	}
	if st, ok := m.Held(a); ok && st.State == Active {
		t.Errorf("the late image brings back the deleted record's standing: %+v", st)
	}
	e.want(e.do("GET", r.path(""), nil, ""), 404, protocol.CodeMailboxNotFound)
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path(""), r.registration(3), r.pass(3)), 201, "")
}

// A late image of a record, applied once its address has registered anew
// after the sweep took it, leaves the record made again: that record is the
// later by its created (version), and its new signer's pass is taken. On
// PostgreSQL the feed can bring the image there, behind the sweep's delete.
func TestALateImageOfTheRecordBeforeLeavesTheRecordMadeAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, relaxed())
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	now := e.clock.Now()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	e.want(e.do("PUT", r.path("/acl"), aclOf([]string{"*"}, nil), r.pass(1)), 200, "")
	late, known := m.Known(a) // the identity's, at rev 2
	if !known || !late.open() {
		t.Fatalf("the record is not held: %v", late)
	}
	e.want(e.do("PUT", r.path("/revocation"), r.certs(1), ""), 200, "")
	r.prekey(2, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	if err := m.DeleteMailbox(ctx, a); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Second) // as the sweep does, which takes a record days after it was made
	e.want(e.do("GET", r.path(""), nil, ""), 404, protocol.CodeMailboxNotFound)
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path(""), r.registration(3), r.pass(3)), 201, "")
	if _, err := m.Mailbox(ctx, a); err != nil { // the record made again in the cache
		t.Fatal(err)
	}
	m.apply(Change{Kind: RecordChange, Addr: a, Mailbox: late})
	e.want(e.do("GET", r.path("/acl"), nil, r.pass(3)), 200, "")
}

// A mailbox's record carries its expiry, in ms, and nothing its identity
// revoked, which is a row of the revocations table; a revocation of the
// address deletes the record and keeps that row, which has no expiry.
// PostgreSQL only.
func TestTheRecordAndTheRevocationsAreTwoRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, s := sharedEnv(t)
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	e.want(e.do("PUT", r.path("/revocation"), r.certs(1), ""), 200, "")
	revsOf := func() row {
		t.Helper()
		rows, err := rowsOf(s.pool().Query(ctx, `SELECT * FROM revocations WHERE addr = $1`, a[:]))
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			return nil
		}
		return rows[0]
	}
	rec, revs := s.storedRecord(t, a), revsOf()
	b, _ := e.stands(a)
	if exp, err := rec.time("expires_at"); err != nil || !exp.Equal(msTime(b.Expires)) {
		t.Fatalf("the record's expires_at is %v (%v), want %v", exp, err, msTime(b.Expires))
	}
	for _, name := range []string{"revocation", "revoked_certs", "revoked_certs_sig", "through"} {
		if _, ok := rec[name]; ok {
			t.Errorf("the record carries %s", name)
		}
	}
	if through, err := revs.uint("through"); err != nil || through != 1 {
		t.Fatalf("the revocations row: through %d, %v", through, err)
	}
	if _, ok := revs["expires_at"]; ok {
		t.Error("the revocations row has an expiry")
	}
	rev, err := protocol.SignRevocation(r.signer.key, a)
	if err != nil {
		t.Fatal(err)
	}
	e.want(e.do("PUT", r.path("/revocation"), protocol.Revocations{Identity: r.id.Document(), Revocation: rev}, ""), 201, "")
	if s.storedRecord(t, a) != nil {
		t.Error("the revocation of the address left the mailbox's record")
	}
	if revs = revsOf(); revs == nil {
		t.Fatal("the revocation of the address left no revocations row")
	}
	if ok, err := revs.has("revocation"); err != nil || !ok {
		t.Error("the revocations row does not keep the revocation of the address")
	}
}

// A second process that holds a mailbox learns from the feed what another
// wrote: a revocation of the mailbox's certificates, after which it still
// takes the identity's pass, and the revocation of its address, each answered
// from its memory once it arrives. PostgreSQL only.
func TestASecondProcessLearnsWhatIsRevoked(t *testing.T) {
	t.Parallel()
	e, _ := sharedEnv(t)
	other := startPostgres(t, e.clock.Now)
	srv := httptest.NewServer(apitest.Handler(t, New(Config{Store: other, Limits: relaxed(), Now: e.clock.Now, Ready: other.Ready}).Handler()))
	defer srv.Close()
	e2 := &env{t: t, clock: e.clock, srv: srv}
	// within waits up to ten seconds for the second process to answer as
	// want, through the feed.
	within := func(what string, call func() reply, status int, code protocol.Code) {
		t.Helper()
		var r reply
		for range 100 {
			if r = call(); r.status == status && r.code() == code {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: the second process answers %d %s, want %d %s", what, r.status, r.code(), status, code)
	}

	certs := e.raw().certified().register(protocol.MaxPrekeyLifetime)
	poll := func(r *raw) func() reply {
		return func() reply {
			return e2.do("GET", r.path("/messages"), nil, e2.passFor(r.by[1], r.id.Address(), e2.name()))
		}
	}
	e2.want(poll(certs)(), 200, "") // the second process holds it
	e.want(e.do("PUT", certs.path("/revocation"), certs.certs(1), ""), 200, "")
	within("the mailbox's certificate revoked", poll(certs), 401, protocol.CodeCertificateRevoked)
	e2.want(e2.do("GET", certs.path("/messages"), nil, e2.passFor(certs.signer, certs.id.Address(), e2.name())), 200, "")

	revoked := e.raw().register(protocol.MaxPrekeyLifetime)
	e2.want(poll(revoked)(), 200, "")
	rev, err := protocol.SignRevocation(revoked.signer.key, revoked.id.Address())
	if err != nil {
		t.Fatal(err)
	}
	e.want(e.do("PUT", revoked.path("/revocation"), protocol.Revocations{Identity: revoked.id.Document(), Revocation: rev}, ""), 201, "")
	within("the address revoked", poll(revoked), 410, protocol.CodeMailboxRevoked)
}

// readsCounted is a backend that counts the reads of an address and of a
// mailbox's live messages: what a poll would make if it left the process.
type readsCounted struct {
	Backend
	reads atomic.Int64
}

func (b *readsCounted) ReadAddress(ctx context.Context, a protocol.Address) (*Mailbox, *Revocations, error) {
	b.reads.Add(1)
	return b.Backend.ReadAddress(ctx, a)
}

func (b *readsCounted) ReadLive(ctx context.Context, mailbox protocol.Address) ([]Header, error) {
	b.reads.Add(1)
	return b.Backend.ReadLive(ctx, mailbox)
}

// A mailbox's first call to a process makes the reads that load it
// (ARCHITECTURE.md § Startup), and a call after it makes none: a poll of a
// loaded mailbox never leaves the process. Two memories over one in-memory
// backend, every call of the second's backend counted (faults: each read at
// its answer, each write as it reaches it), as a process started after the
// mailbox was made.
func TestAMailboxsFirstCallReadsItAndTheNextReadsNothing(t *testing.T) {
	t.Parallel()
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	b := newMemBackend(clk.Now)
	first := newMemory(clk.Now, DefaultMailboxCache, nil, nil)
	first.backend = b
	_ = b.Start(context.Background(), first.apply)
	second := newMemory(clk.Now, DefaultMailboxCache, nil, nil)
	second.backend = b
	counted := injectFaults(second)
	var reads atomic.Int64
	counted.read = func(string) { reads.Add(1) }
	serve := func(m *Memory) *env {
		srv := httptest.NewServer(apitest.Handler(t, New(Config{Store: m, Limits: relaxed(), Now: clk.Now}).Handler()))
		t.Cleanup(srv.Close)
		return &env{t: t, clock: clk, srv: srv}
	}
	e, e2 := serve(first), serve(second)
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	poll := func() reply {
		return e2.do("GET", r.path("/messages"), nil, e2.passFor(r.by[1], r.id.Address(), e2.name()))
	}
	e2.want(poll(), http.StatusOK, "")
	if n := reads.Swap(0); n == 0 {
		t.Fatal("control: the mailbox's first call read nothing of the backend")
	}
	wrote := counted.wrote.Load()
	e2.want(poll(), http.StatusOK, "")
	if n, w := reads.Load(), counted.wrote.Load()-wrote; n != 0 || w != 0 {
		t.Errorf("a call to a loaded mailbox made %d reads and %d writes of the backend; want none", n, w)
	}
}

// A second process in the window a revocation of an address opens there
// (dromas-dev/dromas-client#365, #505): it holds the mailbox, its record cache
// has lost the record, as --mailbox-cache's LRU does under load, and its feed
// brings the image of the revocations row before the purge's deletion of
// the record, two statements one after the other.
// In the window its poll is 410 mailbox_revoked from memory, with no read, and
// carries no record (revokedAt), and the read of the mailbox is 410 with the
// record. Once the deletion comes, the poll reads the address and carries
// the record too. Two memories over one in-memory backend, the second's
// feed handed over by the test in that order.
func TestASecondProcessInARevocationsWindow(t *testing.T) {
	t.Parallel()
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	b := newMemBackend(clk.Now)
	first := newMemory(clk.Now, DefaultMailboxCache, nil, nil)
	first.backend = b
	counted := &readsCounted{Backend: b}
	second := newMemory(clk.Now, DefaultMailboxCache, nil, nil)
	second.backend = counted
	var mu sync.Mutex
	var feed []Change // the second's, not yet applied
	_ = b.Start(context.Background(), func(c Change) {
		first.apply(c)
		mu.Lock()
		feed = append(feed, c)
		mu.Unlock()
	})
	// deliver applies to the second every change made so far, in order, but
	// those hold keeps back, which it returns.
	deliver := func(hold func(Change) bool) []Change {
		b.deliver()
		mu.Lock()
		cs := feed
		feed = nil
		mu.Unlock()
		var held []Change
		for _, c := range cs {
			if hold(c) {
				held = append(held, c)
				continue
			}
			second.apply(c)
		}
		return held
	}
	serve := func(m *Memory) *env {
		srv := httptest.NewServer(apitest.Handler(t, New(Config{Store: m, Limits: relaxed(), Now: clk.Now}).Handler()))
		t.Cleanup(srv.Close)
		return &env{t: t, clock: clk, srv: srv}
	}
	e, e2 := serve(first), serve(second)

	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	deliver(func(Change) bool { return false })
	poll := func() reply { return e2.do("GET", r.path("/messages"), nil, e2.passFor(r.by[1], a, e2.name())) }
	e2.want(poll(), http.StatusOK, "")       // the second process holds the mailbox
	second.cache.write(a, evicted[*Mailbox]) // and its record cache loses it
	sig, err := protocol.SignRevocation(r.signer.key, a)
	if err != nil {
		t.Fatal(err)
	}
	e.want(e.do("PUT", r.path("/revocation"), protocol.Revocations{Identity: r.id.Document(), Revocation: sig}, ""), http.StatusCreated, "")
	deletion := deliver(func(c Change) bool { return c.Kind == RecordChange && c.Gone })
	if len(deletion) != 1 {
		t.Fatalf("the revocation's purge deleted the record %d times", len(deletion))
	}
	if st, ok := second.Held(a); !ok || st.State != Revoked {
		t.Fatalf("the second process holds the address as %+v, %v: not the window", st, ok)
	}
	if rec, ok := second.Known(a); ok {
		t.Fatalf("the second process's record cache holds %+v: not the window", rec)
	}

	before := counted.reads.Load()
	got := poll()
	e2.want(got, http.StatusGone, protocol.CodeMailboxRevoked)
	if n := counted.reads.Load() - before; n != 0 {
		t.Errorf("the poll in the window read the store %d times", n)
	}
	if held(t, got) != nil {
		t.Error("the poll in the window carries a record, which memory does not hold")
	}
	read := e2.do("GET", r.path(""), nil, "")
	e2.want(read, http.StatusGone, protocol.CodeMailboxRevoked)
	if rec := held(t, read); rec == nil || !bytes.Equal(rec.Revocation, sig) || !bytes.Equal(rec.Identity, r.id.Document()) {
		t.Errorf("the read in the window carries %s, want the revocation", read.body)
	}

	second.apply(deletion[0])
	got = poll()
	e2.want(got, http.StatusGone, protocol.CodeMailboxRevoked)
	if rec := held(t, got); rec == nil || !bytes.Equal(rec.Revocation, sig) {
		t.Errorf("the poll after the window carries %s, want the revocation", got.body)
	}
}

// A late image that arrives while the address's load is in flight is judged once the
// load is done, by what it read: a load that found no record drops what memory
// holds of the address, as with no load in flight, so the next use reads it. A
// load that found one takes the image if it is newer.
func TestALateImageDuringALoadIsJudgedByWhatTheLoadRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var a protocol.Address
	a[0] = 7
	for name, c := range map[string]struct {
		read mailboxRead
		held bool
	}{
		"no record": {mailboxRead{}, false},
		"a record":  {mailboxRead{exists: true, created: 1, rev: 1}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newIndex()
			reading, finish := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- x.ensure(ctx, a, func() (mailboxRead, error) {
					close(reading)
					<-finish
					return c.read, nil
				})
			}()
			<-reading
			x.imageStanding(a, Standing{}, version{1, 2})
			close(finish)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			sh := x.shard(a)
			sh.mu.Lock()
			m := sh.mailboxes[a]
			sh.mu.Unlock()
			if (m != nil) != c.held {
				t.Fatalf("held %v after the load", m != nil)
			}
			if m != nil && m.rev != 2 {
				t.Errorf("rev %d: the newer image was not taken", m.rev)
			}
		})
	}
}
