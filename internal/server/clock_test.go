package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/protocol"
)

// Every check is exact at the clock of whoever makes it, and whoever makes a
// time-limited thing leaves room for a clock that is off (PROTOCOL.md §3.4):
// protocol.MaxSkew, and for a pass protocol.PassSkew. So the server takes a
// new pass from a mailbox whose clock is less than protocol.PassLifetime
// behind its own and up to protocol.PassSkew ahead. A client runs only while
// its clock is within protocol.PassSkew of the Date on its server's answers,
// either way, and stops at the first answer dated further off (PROTOCOL.md
// §12.1). These tests give a mailbox a clock of its own, set apart from the
// server's: every other test here shares one clock between the two, and so
// cannot see a check that only a second of difference fails. A test that
// drives the server through the Go client keeps the mailbox within
// protocol.PassSkew, where the client runs; the server's own edges, past
// what a client runs at, are reached with requests made by hand at a clock
// set apart (at).

// skewed returns the options of a mailbox whose clock is *off from the server's.
func (e *env) skewed(off *time.Duration) client.Options {
	o := e.opts()
	o.Now = func() time.Time { return e.clock.Now().Add(*off) }
	return o
}

// at runs f with the test's clock set off from the server's, as a mailbox
// whose clock is that far off makes what it sends, then sets the clock back.
// The server reads the same clock, so f makes no request.
func (e *env) at(off time.Duration, f func()) {
	e.clock.Add(off)
	defer e.clock.Add(-off)
	f()
}

// listed is the number of messages a list answer names, or -1 for a body
// that is no list.
func listed(r reply) int {
	var l protocol.MessageList
	if json.Unmarshal(r.body, &l) != nil {
		return -1
	}
	return len(l.Messages)
}

// The server takes what a mailbox makes at a clock less than
// protocol.PassLifetime behind its own, or up to protocol.PassSkew ahead,
// each exact to the second: its registration under a certificate made at that
// clock, with a pass signed then, its list of a message sent to it, its send,
// and its renewal. Behind, that is wider than a client runs at
// (TestAMailboxWhoseClockIsWithinPassSkewWorksInFull), so the requests are
// made by hand. TestAMailboxWhoseClockIsTooFarOffIsRefusedAndTold holds the
// second past each edge.
func TestAMailboxWhoseClockIsOffByLessThanThePassAllows(t *testing.T) {
	t.Parallel()
	for _, off := range []time.Duration{-(protocol.PassLifetime - time.Second), -protocol.PassLifetime / 2, -(protocol.PassSkew + time.Second), -time.Second, time.Second, protocol.PassSkew} {
		e := newEnv(t, relaxed())
		other := e.raw().register(protocol.PrekeyLifetime) // on the server's clock
		r := e.raw().certified()
		var reg protocol.RegisterRequest
		var pass string
		e.at(off, func() {
			r.prekey(2, e.clock.Now().Add(protocol.PrekeyLifetime), nil)
			reg, pass = r.registration(2), r.pass(2)
		})
		ok := func(what string, got reply, status int) bool {
			t.Helper()
			if got.status != status {
				t.Errorf("a clock %v off: %s: %d %s, want %d", off, what, got.status, got.body, status)
				return false
			}
			return true
		}
		if !ok("its registration", e.do("PUT", r.path(""), reg, pass), http.StatusCreated) {
			continue
		}
		steady(t, e.store, r.id.Address())
		ok("a message to it", e.sendTo(r, 2, other, 1), http.StatusCreated)
		if got := e.do("GET", r.path("/messages"), nil, pass); ok("its list", got, http.StatusOK) && listed(got) != 1 {
			t.Errorf("a clock %v off: its list names %d messages, want 1", off, listed(got))
		}
		ok("its send", e.do("POST", other.path("/messages"), other.sealed(1, sealFor(t, other, 1)), pass), http.StatusCreated)
		var up protocol.PrekeyRequest
		var next string
		e.at(off, func() {
			r.prekey(3, e.clock.Now().Add(protocol.PrekeyLifetime), nil)
			up, next = r.upload(3), r.pass(3)
		})
		ok("its renewal", e.do("PUT", r.path("/prekey"), up, next), http.StatusOK)
		ok("its list after the renewal", e.do("GET", r.path("/messages"), nil, next), http.StatusOK)
	}
}

// A mailbox whose clock is within protocol.PassSkew of the server's, either
// way, as far off as a client runs at (PROTOCOL.md §12.1), works in full
// through the Go client: it registers, a message under a certificate made that
// moment reaches it and is delivered, its own message is delivered, and it
// renews.
func TestAMailboxWhoseClockIsWithinPassSkewWorksInFull(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, off := range []time.Duration{-protocol.PassSkew, -2 * time.Minute, -time.Second, time.Second, 2 * time.Second, 30 * time.Second, protocol.PassSkew / 2, protocol.PassSkew - time.Minute, protocol.PassSkew} {
		e := newEnv(t, relaxed())
		b, err := client.Init(ctx, t.TempDir(), landAll(e.skewed(&off)))
		if err != nil {
			t.Errorf("a clock %v off: init: %v", off, err)
			continue
		}
		fresh := e.mailbox() // made this moment, on the server's clock: no certificate is newer
		if _, err := fresh.Send(ctx, b.Address(), "under a certificate made this moment"); err != nil {
			t.Errorf("a clock %v off: a message to it: %v", off, err)
		}
		if res, err := b.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("a clock %v off: it reads: %+v, %v", off, res, err)
		}
		if _, err := b.Send(ctx, fresh.Address(), "from the mailbox whose clock is off"); err != nil {
			t.Errorf("a clock %v off: it sends: %v", off, err)
		}
		if res, err := fresh.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("a clock %v off: its message is read: %+v, %v", off, res, err)
		}
		if _, err := b.Rekey(ctx); err != nil {
			t.Errorf("a clock %v off: it renews: %v", off, err)
		}
	}
}

// The two mailboxes at the far edges of what a client runs at,
// protocol.PassSkew fast and protocol.PassSkew slow, exchange messages under
// certificates made that moment.
func TestTheTwoClocksFurthestApart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, relaxed())
	fast, slow := protocol.PassSkew, -protocol.PassSkew
	f, err := client.Init(ctx, t.TempDir(), landAll(e.skewed(&fast)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := client.Init(ctx, t.TempDir(), landAll(e.skewed(&slow)))
	if err != nil {
		t.Fatal(err)
	}
	send(t, f, s, "from the fast mailbox to the slow one")
	send(t, s, f, "from the slow mailbox to the fast one")
	for _, b := range []*client.Mailbox{f, s} {
		if res, err := b.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("%+v, %v", res, err)
		}
	}
}

// Further off, the server refuses the mailbox, each check exact at its clock
// to the second: protocol.PassLifetime or more behind, for its pass, which
// has run out; more than protocol.PassSkew ahead, for its pass, which runs out
// more than protocol.MaxPassLifetime ahead; more than protocol.MaxSkew ahead,
// for its statement, under a certificate that has not begun and ending past
// protocol.MaxPrekeyLifetime, before its pass is read. The date on every
// answer is how the server says what its clock reads (the server's words are
// not shown: PROTOCOL.md §11.3). A Go client stops at its server's first
// answer dated more than protocol.PassSkew off, before any of these
// (PROTOCOL.md §12.1), which is the client repo's to test, so the requests
// here are made by hand. A mailbox that cannot register leaves nothing in the
// way of registering once its clock is right.
func TestAMailboxWhoseClockIsTooFarOffIsRefusedAndTold(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		off    time.Duration
		status int
		code   protocol.Code
	}{
		{-protocol.PassLifetime, http.StatusUnauthorized, protocol.CodePassExpired},
		{protocol.PassSkew + time.Second, http.StatusUnauthorized, protocol.CodePassExpired},
		{protocol.MaxSkew + time.Second, http.StatusBadRequest, protocol.CodeInvalidValidityPeriod},
	} {
		e := newEnv(t, relaxed())
		r := e.raw().certified()
		var reg protocol.RegisterRequest
		var pass string
		e.at(c.off, func() {
			r.prekey(2, e.clock.Now().Add(protocol.PrekeyLifetime), nil)
			reg, pass = r.registration(2), r.pass(2)
		})
		got := e.do("PUT", r.path(""), reg, pass)
		if got.status != c.status || got.code() != c.code {
			t.Errorf("a clock %v off: its registration: %d %s, want %d %s", c.off, got.status, got.body, c.status, c.code)
			continue
		}
		// The server's part of telling the mailbox is the date on its
		// answer, which shows the gap.
		if dated, err := http.ParseTime(got.header.Get("Date")); err != nil || e.clock.Now().Add(c.off).Sub(dated) != c.off {
			t.Errorf("a clock %v off: the answer is dated %q, and the mailbox's clock reads %v", c.off, got.header.Get("Date"), e.clock.Now().Add(c.off))
		}
		r.prekey(2, e.clock.Now().Add(protocol.PrekeyLifetime), nil)
		if got := e.do("PUT", r.path(""), r.registration(2), r.pass(2)); got.status != http.StatusCreated {
			t.Errorf("a clock %v off, then set right: its registration: %d %s", c.off, got.status, got.body)
		}
	}
}

// answered is a ResponseWriter that tells seen the status and the Date of its
// answer.
type answered struct {
	http.ResponseWriter
	seen func(status int, date string)
}

func (w answered) WriteHeader(code int) {
	w.seen(code, w.Header().Get("Date"))
	w.ResponseWriter.WriteHeader(code)
}

// A mailbox holds a pass the server still takes, and its clock then goes back.
// A message waits for it under a certificate that has not begun by the clock as
// it now reads: its sender's clock is a minute less than protocol.PassSkew
// fast, where a client runs, and the reader's goes back far enough that the
// sender's is more than protocol.MaxSkew ahead of it. A mailbox that fetched
// that message would refuse it and ack it. It does not use a kept pass that has
// more left than it was signed for, and the server takes the one it signs
// instead, which runs out less than protocol.PassLifetime behind the server's
// clock, and answers the list dated by its own clock. The mailbox stops at
// that answer, by its check of the Date (PROTOCOL.md §12.1): it fetches and
// acks nothing. The message is delivered when the clock is right.
func TestAMailboxWhoseClockGoesBackFetchesNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t, relaxed())
	var off time.Duration
	b, err := client.Init(ctx, t.TempDir(), landAll(e.skewed(&off)))
	if err != nil {
		t.Fatal(err)
	}
	if res := receive(t, b); len(res.Delivered) != 0 { // the pass is in the mailbox now, and the server remembers it
		t.Fatal(res)
	}
	fast := protocol.PassSkew - time.Minute
	sender, err := client.Init(ctx, t.TempDir(), landAll(e.skewed(&fast)))
	if err != nil {
		t.Fatal(err)
	}
	send(t, sender, b, "under a certificate that begins ahead of the reader's clock")

	var mu sync.Mutex
	var asked []string
	status, date := 0, ""
	list := "/v1/" + b.Address().String() + "/messages"
	e.setMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == list {
			next.ServeHTTP(answered{w, func(s int, d string) { mu.Lock(); status, date = s, d; mu.Unlock() }}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
	off = fast - protocol.MaxSkew - time.Minute
	res, err := b.Receive(ctx)
	e.setMiddle(nil)
	mu.Lock()
	defer mu.Unlock()
	if _, stopped := errors.AsType[*client.RefusedError](err); !stopped || (res != nil && len(res.Delivered)+len(res.Refused) != 0) {
		t.Fatalf("its clock set back %v: %+v, %v", -off, res, err)
	}
	// The server took the pass the mailbox signed at that clock, and dated its
	// answer by its own clock, more than protocol.PassSkew from the mailbox's.
	if status != http.StatusOK || date != e.clock.Now().UTC().Format(http.TimeFormat) {
		t.Fatalf("its clock set back %v: the list answered %d, dated %q: the test does not reach the case", -off, status, date)
	}
	for _, a := range asked {
		if strings.HasPrefix(a, http.MethodGet+" "+list+"/") || strings.HasPrefix(a, http.MethodDelete+" ") {
			t.Fatalf("its clock set back %v: it asked %s", -off, a)
		}
	}
	// Control: at that clock the message would be refused, so the stop above is
	// what kept it: it is dated more than MaxSkew ahead of the reader's clock,
	// and a certificate it is signed under, where the sender signs under
	// one, has not begun.
	if fast-off <= protocol.MaxSkew {
		t.Fatalf("the sender's clock is %v ahead of the reader's, within the %v a reader takes: the test does not reach the case", fast-off, protocol.MaxSkew)
	}
	held, rerr := e.store.Mailbox(ctx, sender.Address())
	if rerr != nil || held == nil {
		t.Fatalf("the sender's record: %v", rerr)
	}
	if began, err := protocol.CertificateBegan(held.Signature); err == nil && !began.After(e.clock.Now().Add(off)) {
		t.Fatalf("the sender's certificate began %v, which is not after the reader's clock: the test does not reach the case", began)
	}
	off = 0
	if res := receive(t, b); len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Fatalf("on time again: %+v", res)
	}
}

// The server takes a prekey statement that ends up to an hour past
// protocol.PrekeyLifetime, the longest a client signs one for, and refuses one
// a second longer. And it dates every
// answer by that clock, which is how a refusal for a time states it.
func TestThePrekeyCeilingAndTheDateOnAnAnswer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	for _, c := range []struct {
		ends   time.Duration
		status int
		code   protocol.Code
	}{
		{protocol.PrekeyLifetime, http.StatusCreated, ""},
		{protocol.PrekeyLifetime + 2*time.Second, http.StatusCreated, ""},
		{protocol.MaxPrekeyLifetime, http.StatusCreated, ""},
		{protocol.MaxPrekeyLifetime + time.Second, http.StatusBadRequest, protocol.CodeInvalidValidityPeriod},
	} {
		r := e.raw()
		r.prekey(1, now.Add(c.ends), nil)
		rep := e.do("PUT", r.path(""), r.registration(1), r.pass(1))
		e.want(rep, c.status, c.code)
		if got, want := rep.header.Get("Date"), now.UTC().Format(http.TimeFormat); got != want {
			t.Errorf("a prekey ending %v from now: the answer is dated %q, and the server's clock reads %q", c.ends, got, want)
		}
	}
	// The clock the answers are dated by is the one the checks read, wherever it is set.
	e.clock.Add(100 * 24 * time.Hour)
	if got, want := e.do("GET", e.raw().path(""), nil, "").header.Get("Date"), e.clock.Now().UTC().Format(http.TimeFormat); got != want {
		t.Errorf("an answer is dated %q, and the server's clock reads %q", got, want)
	}
}

// slowBody is a request body that gives its first part, then waits until the
// server has begun to read it (begun), calls move, which moves the server's
// clock on, and gives the rest: a body that takes that long to arrive, by the
// server's clock.
type slowBody struct {
	first, rest []byte
	begun       <-chan struct{}
	move        func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	if len(b.first) > 0 {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	if b.move != nil {
		<-b.begun
		b.move()
		b.move = nil
	}
	if len(b.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

// signal is a request body that closes begun at its first Read.
type signal struct {
	io.ReadCloser
	once  *sync.Once
	begun chan struct{}
}

func (s signal) Read(p []byte) (int, error) {
	s.once.Do(func() { close(s.begun) })
	return s.ReadCloser.Read(p)
}

// An answer is dated as it is made, not when its request arrived (RFC 9110
// §6.6.1): a send whose body takes longer than protocol.PassSkew to arrive,
// by the server's clock, is answered dated at its end, so a client whose clock
// is right takes the receipt rather than stopping at it (PROTOCOL.md §12.1).
func TestAnAnswerIsDatedWhenItIsMade(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	from, to := e.raw().register(protocol.PrekeyLifetime), e.raw().register(protocol.PrekeyLifetime)
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, to.keys[1].Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(bytes.Repeat([]byte("x"), 32<<10))
	_ = w.Close()
	send := to.sealed(1, ct.Bytes())
	took := protocol.PassSkew + time.Minute
	begun, once := make(chan struct{}), &sync.Once{}
	e.setMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		r.Body = signal{r.Body, once, begun}
		next.ServeHTTP(w, r)
	})
	// The first part is past what the transport buffers, so the request's
	// head reaches the server before the rest is given.
	split := 16 << 10
	arrived := e.clock.Now()
	body := &slowBody{first: send.ciphertext[:split], rest: send.ciphertext[split:], begun: begun, move: func() { e.clock.Add(took) }}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+to.path("/messages")+"?"+send.Encode(), body)
	req.ContentLength = int64(len(send.ciphertext))
	req.Header.Set("Content-Type", protocol.CiphertextContentType)
	req.Header.Set("Authorization", from.pass(1))
	resp, err := e.httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got, want := resp.Header.Get("Date"), arrived.Add(took).UTC().Format(http.TimeFormat); resp.StatusCode != http.StatusCreated || got != want {
		t.Fatalf("a send whose body took %v: %d, dated %q; want 201, dated %q, not %q, when it arrived", took, resp.StatusCode, got, want, arrived.UTC().Format(http.TimeFormat))
	}
}
