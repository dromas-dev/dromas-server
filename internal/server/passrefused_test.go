package server

// How a pass is refused (PROTOCOL.md §8; dromas-dev/dromas-server#93).
//
// Every certificate_superseded to a pass names, in certificate_serial, the
// certificate the call takes a pass under, at each caller of checkPass and
// checkPassBounded: register for a new mailbox, registered for a mailbox held in
// memory or read, prekey's identical retry and its upload, owner and sender.
// Each test below reaches one caller, and both of passCheck's refusals where
// a caller can reach the second (a record that does not verify).
//
// A mailbox whose current certificate its identity revoked is answered
// certificate_revoked from its record, at every call that takes a pass under
// that certificate, but for the identity's pass, which is always taken; and
// the way back is an upload under a later certificate, whose pass is read
// under that one or the identity's.
//
// A pass under a certificate, at a mailbox whose identity signs its current
// statement, is certificate_superseded with no certificate_serial
// (PROTOCOL.md §5, §8).

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// unknownStore is a store whose memory holds no record (Known), as a
// process's that has not loaded the mailbox: a registration of a mailbox that exists
// then reads the record, under the registrations it would spend, which it
// gives back, and is answered from it by registered, as one held in memory
// is.
type unknownStore struct{ Store }

func (unknownStore) Known(protocol.Address) (*Mailbox, bool) { return nil, false }

// at3 is a raw mailbox under certificates, registered at prekey 2 under
// certificate 2, then renewed to prekey 3 under certificate 3: its current
// certificate is 3, and work[2] is a certificate of its identity that was its
// current one before.
func at3(e *env) *raw {
	e.t.Helper()
	r := e.raw()
	r.registerCertified(protocol.MaxPrekeyLifetime)
	r.prekey(3, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 200, "")
	if _, c := e.numbers(r.id.Address()); c != 3 {
		e.t.Fatalf("the mailbox stands at certificate %d, want 3", c)
	}
	return r
}

// otherPasses are passes of r under certificates of its identity other than
// serial n: one below it that r stood at (2), one never on record below it,
// below it (1), and one never on record above it (n+1).
func otherPasses(r *raw, n uint64) map[string]string {
	return map[string]string{
		"under certificate 2, the mailbox's before":  r.e.passFor(r.work[2], r.id.Address(), r.e.name()),
		"under certificate 1, never on record":       r.e.passFor(r.certify(1), r.id.Address(), r.e.name()),
		"under a certificate above, never on record": r.e.passFor(r.certify(n+1), r.id.Address(), r.e.name()),
	}
}

// forgeRecord writes into r's record a certificate for r's address, of the
// record's serial, in every rule, that another key signed, and returns a
// pass under it: its rank is the record's, and the identity's check of the
// certificate refuses it (the second certificate_superseded).
func forgeRecord(e *env, r *raw) string {
	e.t.Helper()
	ctx := context.Background()
	a := r.id.Address()
	b, err := e.store.Mailbox(ctx, a)
	if err != nil || b == nil {
		e.t.Fatalf("the mailbox's record: %v", err)
	}
	work := newKey(e.t)
	statement, err := protocol.NewCertificateStatement(a, work.PublicKey(), b.Rank, e.clock.Now(), DefaultLimits().MaxCertificateLifetime)
	if err != nil {
		e.t.Fatal(err)
	}
	b.Certificate, b.CertificateSig, b.Signer = statement, e.raw().signer.sign(e.t, statement), sha256.Sum256(statement)
	if err := e.store.UpdateMailbox(ctx, b); err != nil {
		e.t.Fatal(err)
	}
	pass, _, err := protocol.NewPass(work, a, b.Rank, e.name(), e.clock.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return pass
}

// onRecord is r's registration of statement serial, carrying the certificate
// r's record holds, whatever it is: an identical retry of the record
// (PROTOCOL.md §2.3).
func onRecord(e *env, r *raw, serial uint64) protocol.RegisterRequest {
	e.t.Helper()
	b := mustMailbox(e.t, e, r.id.Address())
	req := r.registration(serial)
	req.Certificate, req.CertificateSignature = b.Certificate, b.CertificateSig
	return req
}

// notCurrentNaming is wantNotCurrent, and the detail names the same number
// as the member: fail sets the member from the value it formats.
func (e *env) notCurrentNaming(r reply, n uint64) {
	e.t.Helper()
	e.wantNotCurrent(r, n)
	if d := r.problem().Detail; !strings.Contains(d, " "+strconv.FormatUint(n, 10)+",") {
		e.t.Fatalf("the detail names another number than certificate_serial %d: %q", n, d)
	}
}

// register: a new mailbox's registration takes a pass under its statement's
// certificate, and names that one.
func TestARegistrationOfANewMailboxNamesItsStatementsCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw().certified()
	r.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	r.certify(1)
	for name, pass := range map[string]string{
		"under certificate 1, below": r.pass(1),
		"under certificate 6, above": e.passFor(r.certify(6), r.id.Address(), e.name()),
	} {
		t.Logf("register %s", name)
		e.notCurrentNaming(e.do("PUT", r.path(""), r.registration(5), pass), 5)
	}
	// A pass naming the statement's certificate's serial, by another
	// certificate of that serial, is no pass of the signer the call takes:
	// invalid_pass (PROTOCOL.md §8).
	e.want(e.do("PUT", r.path(""), r.registration(5), e.passFor(r.certify(5), r.id.Address(), e.name())), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path(""), r.registration(5), r.pass(5)), 201, "")

	// An address whose identity revoked certificates before it registered
	// anything (a record, no mailbox): the same line, with what is kept.
	m := e.raw()
	if got := e.do("PUT", m.path("/revocation"), m.certs(2), ""); got.status >= 300 {
		t.Fatalf("the revocation of certificates of an address with no mailbox: %d %s", got.status, got.body)
	}
	m.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	e.notCurrentNaming(e.do("PUT", m.path(""), m.registration(5), e.passFor(m.certify(4), m.id.Address(), e.name())), 5)
	e.notCurrentNaming(e.do("PUT", m.path(""), m.registration(5), e.passFor(m.certify(1), m.id.Address(), e.name())), 5)
	e.want(e.do("PUT", m.path(""), m.registration(5), m.pass(5)), 201, "")
}

// registered, read: a registration of a mailbox that exists, which this
// process's memory does not hold, names the mailbox's current certificate, for a
// pass under another certificate and for a record that does not verify.
func TestARegistrationOfAMailboxNotInMemoryNamesItsCurrentCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed(), func(c *Config) { c.Store = unknownStore{c.Store} })
	r := at3(e)
	for name, pass := range otherPasses(r, 3) {
		t.Logf("registration %s", name)
		e.notCurrentNaming(e.do("PUT", r.path(""), r.registration(3), pass), 3)
	}
	e.want(e.do("PUT", r.path(""), r.registration(3), r.pass(3)), 200, "")
	pass := forgeRecord(e, r)
	e.notCurrentNaming(e.do("PUT", r.path(""), onRecord(e, r, 3), pass), 3)
}

// registered: the same, for a mailbox this process holds.
func TestARegistrationOfAMailboxInMemoryNamesItsCurrentCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := at3(e)
	for name, pass := range otherPasses(r, 3) {
		t.Logf("registration %s", name)
		e.notCurrentNaming(e.do("PUT", r.path(""), r.registration(3), pass), 3)
	}
	e.want(e.do("PUT", r.path(""), r.registration(3), r.pass(3)), 200, "")
	pass := forgeRecord(e, r)
	e.notCurrentNaming(e.do("PUT", r.path(""), onRecord(e, r, 3), pass), 3)
}

// prekey, an identical retry: the mailbox's current certificate.
func TestAnIdenticalUploadNamesTheCurrentCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := at3(e)
	for name, pass := range otherPasses(r, 3) {
		t.Logf("identical upload %s", name)
		e.notCurrentNaming(e.do("PUT", r.path("/prekey"), r.upload(3), pass), 3)
	}
	e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 200, "")
	pass := forgeRecord(e, r)
	held := onRecord(e, r, 3)
	e.notCurrentNaming(e.do("PUT", r.path("/prekey"), protocol.PrekeyRequest{Prekey: held.Prekey, PrekeySignature: held.PrekeySignature,
		Certificate: held.Certificate, CertificateSignature: held.CertificateSignature}, pass), 3)
}

// prekey, an upload: the new statement's certificate, not the mailbox's current
// one, whatever the pass is under.
func TestAnUploadNamesItsStatementsCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := at3(e)
	r.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	for name, pass := range map[string]string{
		"under certificate 3, the mailbox's current": r.pass(3),
		"under certificate 2, the mailbox's before":  r.pass(2),
		"under certificate 4, never on record":       e.passFor(r.certify(4), r.id.Address(), e.name()),
	} {
		t.Logf("upload %s", name)
		e.notCurrentNaming(e.do("PUT", r.path("/prekey"), r.upload(5), pass), 5)
	}
	e.want(e.do("PUT", r.path("/prekey"), r.upload(5), r.pass(5)), 200, "")
}

// owner: every call a mailbox makes about itself names the mailbox's current
// certificate, for a pass under another certificate and for a record that
// does not verify.
func TestEveryOwnerCallNamesTheCurrentCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := at3(e)
	id := strings.Repeat("a", 64)
	calls := []struct {
		method, path string
		body         any
	}{
		{"GET", "/messages", nil},
		{"GET", "/messages/" + id, nil},
		{"DELETE", "/messages/" + id, nil},
		{"GET", "/acl", nil},
		{"PUT", "/acl", []byte(`{"allow":["*"],"deny":[]}`)},
		{"PUT", "/account", []byte(`{"key":"dra1_AAAA"}`)},
		{"DELETE", "/account", nil},
	}
	for _, c := range calls {
		for name, pass := range otherPasses(r, 3) {
			t.Logf("%s %s %s", c.method, c.path, name)
			e.notCurrentNaming(e.do(c.method, r.path(c.path), c.body, pass), 3)
		}
		if got := e.do(c.method, r.path(c.path), c.body, r.pass(3)); got.status == http.StatusUnauthorized {
			t.Fatalf("control: %s %s under the mailbox's current certificate: %d %s", c.method, c.path, got.status, got.body)
		}
	}
	forged := forgeRecord(e, r)
	for _, c := range calls {
		e.notCurrentNaming(e.do(c.method, r.path(c.path), c.body, forged), 3)
	}
}

// sender: a send names the sender's current certificate.
func TestASendNamesTheSendersCurrentCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r, o := at3(e), e.raw().register(protocol.MaxPrekeyLifetime)
	r.certify(1)
	r.certify(4)
	for _, under := range []uint64{1, 2, 4} {
		t.Logf("send under certificate %d", under)
		e.notCurrentNaming(e.sendTo(o, 1, r, under), 3)
	}
	e.want(e.sendTo(o, 1, r, 3), 201, "")
	forged := forgeRecord(e, r)
	got := e.do("POST", o.path("/messages"), o.sealed(1, []byte("x")), forged)
	e.notCurrentNaming(got, 3)
}

// Once the mailbox's identity revokes its current certificate, every call that
// takes a pass under that certificate is certificate_revoked before any
// signature is checked: with no pass, one under the revoked current
// certificate, one under an older one (revoked too), one under a later one
// never on record, and one that is no pass. The identity's pass is taken. A send can only know whose pass it is by reading
// it, so a send with no pass, or one that is no pass, is invalid_pass
// (PROTOCOL.md §8). The way back is an upload under a later
// certificate, whose pass is read under that one (PROTOCOL.md §8, §11.9).
func TestARevokedCurrentCertificateIsAnsweredBeforeThePass(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r, o := at3(e), e.raw().register(protocol.MaxPrekeyLifetime)
	later := e.passFor(r.certify(5), r.id.Address(), e.name())
	seen := r.pass(3)
	e.want(e.do("GET", r.path("/messages"), nil, seen), 200, "")
	e.want(e.do("PUT", r.path("/revocation"), r.certs(3), ""), 200, "")
	passes := map[string]string{
		"no pass":                              "",
		"not a pass":                           "Bearer " + strings.Repeat("a", 50),
		"under certificate 3, taken before":    seen,
		"under certificate 3, new":             r.pass(3),
		"under certificate 2, revoked too":     r.pass(2),
		"under certificate 5, never on record": later,
	}
	identity := e.passFor(r.signer, r.id.Address(), e.name())
	id := strings.Repeat("a", 64)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/messages", nil},
		{"GET", "/messages/" + id, nil},
		{"DELETE", "/messages/" + id, nil},
		{"GET", "/acl", nil},
		{"PUT", "/acl", []byte(`{"allow":["*"],"deny":[]}`)},
		{"PUT", "/account", []byte(`{"key":"dra1_AAAA"}`)},
		{"DELETE", "/account", nil},
		{"PUT", "", r.registration(3)},
		{"PUT", "/prekey", r.upload(3)},
	} {
		for name, pass := range passes {
			if got := e.do(c.method, r.path(c.path), c.body, pass); got.status != 401 || got.code() != protocol.CodeCertificateRevoked {
				t.Errorf("%s %s %s: %d %s", c.method, c.path, name, got.status, got.body)
			}
		}
		// The identity's pass is always taken (PROTOCOL.md §8), but where the
		// call brings the statement under the revoked certificate.
		got := e.do(c.method, r.path(c.path), c.body, identity)
		if brings := c.method == "PUT" && (c.path == "" || c.path == "/prekey"); brings != (got.status == 401 && got.code() == protocol.CodeCertificateRevoked) || !brings && got.status == 401 {
			t.Errorf("%s %s by the identity: %d %s", c.method, c.path, got.status, got.body)
		}
	}
	if got := e.do("POST", o.path("/messages"), o.sealed(1, []byte("x")), identity); got.status == 401 {
		t.Errorf("a send by the identity: %d %s", got.status, got.body)
	}
	for name, pass := range passes {
		want := protocol.CodeCertificateRevoked
		if name == "no pass" || name == "not a pass" {
			want = protocol.CodeInvalidPass
		}
		if got := e.do("POST", o.path("/messages"), o.sealed(1, []byte("x")), pass); got.status != 401 || got.code() != want {
			t.Errorf("a send %s: %d %s, want %s", name, got.status, got.body, want)
		}
	}
	// A statement under the revoked certificate at a higher serial is refused
	// before its pass, whatever that is under.
	r.prekeyUnder(r.work[3], 4, e.clock.Now().Add(time.Hour), nil)
	passes["by the identity"] = identity
	for name, pass := range passes {
		if got := e.do("PUT", r.path("/prekey"), r.upload(4), pass); got.status != 401 || got.code() != protocol.CodeCertificateRevoked {
			t.Errorf("an upload under the revoked certificate, %s: %d %s", name, got.status, got.body)
		}
	}
	// The way back: a statement under a new certificate, with a pass under
	// it. Its pass is read: one under the revoked current certificate is
	// certificate_superseded, naming the statement's.
	r.prekey(6, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	e.notCurrentNaming(e.do("PUT", r.path("/prekey"), r.upload(6), seen), 6)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(6), r.pass(6)), 200, "")
	e.want(e.do("GET", r.path("/messages"), nil, r.pass(6)), 200, "")
}

// While a mailbox's current certificate is revoked, a pass of any rank but
// the identity's, 0, is certificate_revoked whatever its date or signature
// (PROTOCOL.md §8, §11.4 rule 1). The identity's pass is judged as any pass
// is, which is the control: one run out is pass_expired.
func TestARevokedCertificateAnswersEveryOtherPassFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := at3(e)
	e.want(e.do("PUT", r.path("/revocation"), r.certs(3), ""), http.StatusOK, "")
	a, now := r.id.Address(), e.clock.Now()
	at := func(s *signer, when time.Time) string {
		t.Helper()
		auth, _, err := protocol.NewPass(s.key, a, s.rank(), e.name(), when)
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	byCert := map[string]string{
		"valid":     at(r.work[3], now),
		"run out":   at(r.work[3], now.Add(-time.Hour)),
		"too ahead": at(r.work[3], now.Add(2*time.Hour)),
		"no signature": protocol.PassScheme + ` address="` + a.String() + `", rank="3", not_after="` +
			now.Add(protocol.MaxPassLifetime/2).Format(protocol.TimeLayout) + `", signature="AAAA"`,
	}
	revoked := func() {
		t.Helper()
		for name, pass := range byCert {
			if got := e.do("GET", r.path("/messages"), nil, pass); got.status != http.StatusUnauthorized || got.code() != protocol.CodeCertificateRevoked {
				t.Errorf("a pass under the revoked certificate, %s: %d %s", name, got.status, got.body)
			}
		}
	}
	revoked()
	runOut := at(r.signer, now.Add(-time.Hour))
	e.want(e.do("GET", r.path("/messages"), nil, runOut), http.StatusUnauthorized, protocol.CodePassExpired)
	revoked()
}

// An address with no mailbox whose identity revoked certificates: a registration
// of a statement under one of them is certificate_revoked before its pass is
// read, whatever it carries (PROTOCOL.md §11.7 step 6, §8). Control: one
// above them has its pass read.
func TestARegistrationUnderARevokedCertificateIsAnsweredBeforeThePass(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	m := e.raw()
	e.want(e.do("PUT", m.path("/revocation"), m.certs(4), ""), 200, "")
	m.prekey(3, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	for name, pass := range map[string]string{
		"no pass":                          "",
		"not a pass":                       "Bearer " + strings.Repeat("a", 50),
		"under its statement's":            m.pass(3),
		"under certificate 6, not revoked": e.passFor(m.certify(6), m.id.Address(), e.name()),
	} {
		if got := e.do("PUT", m.path(""), m.registration(3), pass); got.status != 401 || got.code() != protocol.CodeCertificateRevoked {
			t.Errorf("a registration under a revoked certificate, its pass %s: %d %s", name, got.status, got.body)
		}
	}
	m.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", m.path(""), m.registration(5), ""), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", m.path(""), m.registration(5), m.pass(5)), 201, "")
}

// A pass of either form, at a mailbox whose current statement is of the
// other (PROTOCOL.md §5, §8): at a mailbox under a certificate, the
// identity's pass is taken, at every call that takes the mailbox's pass; at a
// mailbox whose identity signs its statement, a pass under a certificate is
// certificate_superseded, naming no certificate, since the mailbox has
// none. Control: each mailbox's own pass is taken at the same calls.
func TestAPassOfEitherForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	w, i, o := e.raw(), e.raw().register(protocol.MaxPrekeyLifetime), e.raw().register(protocol.MaxPrekeyLifetime)
	ws := w.registerCertified(protocol.MaxPrekeyLifetime)
	byIdentity := e.passFor(w.signer, w.id.Address(), e.name())
	underCert := e.passFor(i.certify(7), i.id.Address(), e.name())
	calls := func(r *raw, serial uint64) map[string]func(pass string) reply {
		return map[string]func(pass string) reply{
			"a poll":                    func(p string) reply { return e.do("GET", r.path("/messages"), nil, p) },
			"an identical registration": func(p string) reply { return e.do("PUT", r.path(""), r.registration(serial), p) },
			"an identical upload":       func(p string) reply { return e.do("PUT", r.path("/prekey"), r.upload(serial), p) },
			"a send":                    func(p string) reply { return e.do("POST", o.path("/messages"), o.sealed(1, []byte("x")), p) },
		}
	}
	for name, call := range calls(w, ws) {
		if got := call(byIdentity); got.status == 401 {
			t.Errorf("%s by the identity, at a mailbox under a certificate: %d %s", name, got.status, got.body)
		}
		if got := call(w.pass(ws)); got.status == 401 {
			t.Errorf("control: %s by the mailbox's certificate: %d %s", name, got.status, got.body)
		}
	}
	for name, call := range calls(i, 1) {
		t.Logf("%s under a certificate, at a mailbox its identity signs for", name)
		e.wantNotCurrent(call(underCert), 0)
		if got := call(i.pass(1)); got.status == 401 {
			t.Errorf("control: %s by the mailbox's identity: %d %s", name, got.status, got.body)
		}
	}
}

// A send whose sender this process holds an older record of, as a process the
// feed has not yet brought the sender's renewal to holds it, is taken: its pass
// carries neither key of that record, so the sender's record is read again
// (Server.reread), and the read brings memory's copy forward. A pass under a
// certificate the sender never put on record is still refused after that read
// (ARCHITECTURE.md § The in-process plan, rule 4).
func TestASendUnderARenewalMemoryHasNotSeenIsTaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	now := e.clock.Now()
	to := e.mailbox()
	r := e.raw().register(protocol.MaxPrekeyLifetime) // the identity signs
	a := r.id.Address()
	before, known := m.Known(a)
	if !known || before == nil || before.Rank != 0 {
		t.Fatalf("the identity's record is not held: %v", before)
	}
	r.underCertificates = true
	r.prekey(2, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	// Memory behind the renewal: the record before it, and no load of the
	// sender, as on a process the sender's calls do not reach. The feed's
	// echo of the renewal is applied first, so it moves nothing after.
	settle(t, e)
	behind(m, a, before)
	if b, _ := m.Known(a); b == nil || b.Rank != 0 {
		t.Fatalf("memory is not behind the renewal: %v", b)
	}
	send := "/v1/" + to.Address().String() + "/messages"
	e.want(e.do("POST", send, e.sealTo(to), r.pass(2)), 201, "")
	if b, _ := m.Known(a); b == nil || b.Rank != 2 {
		t.Errorf("the read did not bring memory's copy of the sender forward: %v", b)
	}
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil) // certificate 3, never on record
	e.want(e.do("POST", send, e.sealTo(to), r.pass(3)), 401, protocol.CodeCertificateSuperseded)
}

// The sender's second read is counted as a miss, given back where it finds the
// pass's key and kept where it does not (Server.reread): a send memory was
// behind on costs its caller no miss, and a pass under a certificate the sender
// never put on record costs one, the read's (the pass's check reserves none).
func TestASendersSecondReadIsCountedAsAMiss(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.MissesPerMinute = 1
	e := newEnv(t, l)
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	now := e.clock.Now()
	to := e.mailbox()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	before, _ := m.Known(a)
	r.underCertificates = true
	r.prekey(2, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 200, "")
	settle(t, e)
	behind(m, a, before)
	send := "/v1/" + to.Address().String() + "/messages"
	e.want(e.do("POST", send, e.sealTo(to), r.pass(2)), 201, "")
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil) // certificate 3, never on record
	e.want(e.do("POST", send, e.sealTo(to), r.pass(3)), 401, protocol.CodeCertificateSuperseded)
	var nobody protocol.Address
	e.limited(e.do("GET", "/v1/"+nobody.String(), nil, ""), protocol.QuotaMisses)
}

// A send whose sender's re-read is kept out of memory, by a write to the
// record cache's shard of addresses during the read, is judged by what the
// read found, never by memory's older copy: here memory shows the sender's
// certificate 2 revoked, and the read its renewal under certificate 3.
func TestASendIsJudgedByItsSendersReadEvenWhereMemoryKeepsItOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	now := e.clock.Now()
	to := e.mailbox()
	r := e.raw()
	r.registerCertified(protocol.MaxPrekeyLifetime) // certificate 2
	a := r.id.Address()
	e.want(e.do("PUT", r.path("/revocation"), r.certs(2), ""), 200, "")
	settle(t, e)
	steady(t, e.store, a) // the feed's echo of the revocation may have made memory forget the record (ARCHITECTURE.md § Following the feed)
	revoked, _ := m.Known(a)
	if l, err := revoked.listed(revoked.Rank); err != nil || !l {
		t.Fatalf("memory does not show certificate 2 revoked: %v %v", l, err)
	}
	r.prekey(3, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 200, "")
	settle(t, e)
	send := "/v1/" + to.Address().String() + "/messages"
	for _, keptOut := range []bool{false, true} {
		behind(m, a, revoked)
		h := readHook(m, a, func(context.Context) error {
			if keptOut {
				m.cache.write(sameShard(a), evicted[*Mailbox])
			}
			return nil
		})
		got := e.do("POST", send, e.sealTo(to), r.pass(3))
		h.off()
		if got.status != 201 {
			t.Errorf("the read kept out of memory: %v; the send under certificate 3: %d %s", keptOut, got.status, got.code())
		}
	}
}

// A caller that ends its send during the re-read of its sender keeps the
// read's miss, as a lookup's caller does (lead): the read runs apart from the
// request. Here the backend fails a read whose context has ended, as
// PostgreSQL's does.
func TestASendEndedDuringItsSendersReadKeepsItsMiss(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.MissesPerMinute = 1
	e := newEnv(t, l)
	m, ok := e.store.(*Memory)
	if !ok {
		t.Skipf("the store is %T, not memory", e.store)
	}
	to := e.mailbox()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	a := r.id.Address()
	r.underCertificates = true
	r.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil) // certificate 5, never on record
	settle(t, e)
	m.idx.forget(a)
	var end atomic.Pointer[context.CancelFunc]
	e.setMiddle(func(w http.ResponseWriter, req *http.Request, next http.Handler) {
		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()
		end.Store(&cancel)
		next.ServeHTTP(w, req.WithContext(ctx))
	})
	// The record cache holds the sender, so the one read of its record is
	// the re-read.
	var reads atomic.Int32
	h := readHook(m, a, func(ctx context.Context) error {
		reads.Add(1)
		(*end.Load())() // the caller hangs up
		return ctx.Err()
	})
	e.do("POST", "/v1/"+to.Address().String()+"/messages", e.sealTo(to), r.pass(5))
	h.off()
	e.setMiddle(nil)
	if n := reads.Load(); n != 1 {
		t.Fatalf("the send read its sender's record %d times, not once", n)
	}
	var nobody protocol.Address
	e.limited(e.do("GET", "/v1/"+nobody.String(), nil, ""), protocol.QuotaMisses)
}

// settle applies the feed's echoes of what the test wrote: on PostgreSQL it
// waits for the feed (fed), and in memory it delivers them now, not at the
// next write (memBackend.deliver).
func settle(t *testing.T, e *env) {
	t.Helper()
	fed(t, e.store)
	if mb, ok := e.store.(*Memory).backend.(*memBackend); ok {
		mb.deliver()
	}
}

// behind puts memory's copy of address a at b, with a not loaded, as on a
// process the feed has not brought a's later writes to.
func behind(m *Memory, a protocol.Address, b *Mailbox) {
	m.idx.forget(a)
	m.cache.evict(a)
	m.cache.fill(b, m.cache.begin(a))
}

// sameShard is an address in a's shard of the record cache, other than a.
func sameShard(a protocol.Address) protocol.Address {
	o := a
	o[1] ^= 0xff
	return o
}

// hookedReads runs hook before each read of address a's record, and fails
// the read with what hook returns.
type hookedReads struct {
	Backend
	m    *Memory
	a    protocol.Address
	hook func(ctx context.Context) error
}

// readHook puts hook before m's reads of address a's record, until off.
func readHook(m *Memory, a protocol.Address, hook func(ctx context.Context) error) *hookedReads {
	h := &hookedReads{Backend: m.backend, m: m, a: a, hook: hook}
	m.backend = h
	return h
}

func (h *hookedReads) off() { h.m.backend = h.Backend }

func (h *hookedReads) ReadAddress(ctx context.Context, a protocol.Address) (*Mailbox, *Revocations, error) {
	if a == h.a {
		if err := h.hook(ctx); err != nil {
			return nil, nil, err
		}
	}
	return h.Backend.ReadAddress(ctx, a)
}
