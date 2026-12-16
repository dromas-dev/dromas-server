package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/api/apitest"
	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/protocol"
)

// clock is a settable clock shared by the server and the clients.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// env is a dev server with the clients' view of it. Middleware, when set,
// sits between the clients and the server, to see or change what passes.
type env struct {
	t      *testing.T
	clock  *clock
	store  Store
	server *Server
	srv    *httptest.Server
	// inMemory is the client of a bubbleEnv's server, which the clients
	// and every call use; nil on a real network.
	inMemory *http.Client
	mu       sync.Mutex
	middle   func(w http.ResponseWriter, r *http.Request, next http.Handler)
	// signed holds each pass passFor made, by its signer's key, its rank,
	// its mailbox, its server and its time, so that a pass asked for again at
	// the same clock is the same value, as a client keeps the pass it signed:
	// ML-DSA signs hedged, so a pass signed twice is two values (PROTOCOL.md
	// §3.2), and the server remembers a pass by its value.
	signedMu sync.Mutex
	signed   map[string]string
}

func relaxed() Limits {
	l := DefaultLimits()
	l.SendsPerDay, l.PollBurst, l.RegistrationsPerHour, l.RenewalsPerDay, l.MissesPerMinute, l.SendsBurst, l.RenewalsBurst = 0, 0, 0, 0, 0, 0, 0
	l.ReceiveBurst, l.DrainBurst, l.CallBurst, l.CertificatesPerDay, l.CertificateRevocationsPerDay, l.CertificatesBurst, l.CertificateRevocationsBurst = 0, 0, 0, 0, 0, 0, 0
	l.RangeRegistrationsPerHour, l.RequestBurst, l.RangeRequestBurst, l.RangeMissesPerMinute = 0, 0, 0, 0
	l.MaxBodiesBeforePass, l.MaxBodiesBeforePassPerRange = 0, 0
	return l
}

// newEnv is a test server with limits l, on the test store; each of with
// changes its Config first.
func newEnv(t *testing.T, l Limits, with ...func(*Config)) *env {
	t.Helper()
	e := &env{t: t, clock: &clock{t: time.Now().UTC().Truncate(time.Second)}}
	var ready func() bool
	e.store, ready = newTestStore(t, e.clock.Now)
	return e.serve(l, ready, httptest.NewServer, with...)
}

// bubbleEnv is newEnv for a test inside a testing/synctest bubble, from which
// it is called: the in-memory store, reached over httptest's in-memory
// network, so each goroutine of a call blocks durably, and synctest.Wait
// returns once every call has gone as far as it can go. A test on real time
// and a real network orders its goroutines by sleeping, and a sleep too short
// for a busy runner lets the test pass with the code under test removed.
func bubbleEnv(t *testing.T, l Limits, with ...func(*Config)) *env {
	t.Helper()
	e := &env{t: t, clock: &clock{t: time.Now().UTC().Truncate(time.Second)}}
	e.store = NewMemStore(e.clock.Now)
	e.serve(l, nil, func(h http.Handler) *httptest.Server { return httptest.NewTestServer(t, h) }, with...)
	// The in-memory network takes a request to any address, and a client
	// calls a server over plain HTTP only on a loopback one.
	e.inMemory = e.srv.Client()
	e.srv.URL = "http://127.0.0.1"
	return e
}

// everyPeer trusts every peer's X-Forwarded-For: on a bubbleEnv's in-memory
// network, the peer is the test's own client, at whatever address the
// network gives it.
var everyPeer = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// serve starts e's server on e's store, listening by listen.
func (e *env) serve(l Limits, ready func() bool, listen func(http.Handler) *httptest.Server, with ...func(*Config)) *env {
	t := e.t
	c := Config{Store: e.store, Limits: l, Now: e.clock.Now, Ready: ready}
	for _, f := range with {
		f(&c)
	}
	e.server = New(c)
	h := apitest.Handler(t, e.server.Handler())
	e.srv = listen(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		m := e.middle
		e.mu.Unlock()
		if m != nil {
			m(w, r, h)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) setMiddle(m func(w http.ResponseWriter, r *http.Request, next http.Handler)) {
	e.mu.Lock()
	e.middle = m
	e.mu.Unlock()
}

func (e *env) opts() client.Options {
	return client.Options{Base: e.srv.URL, Now: e.clock.Now, HTTPClient: e.inMemory}
}

// mailbox makes and registers a mailbox.
func (e *env) mailbox() *client.Mailbox {
	e.t.Helper()
	b, err := client.Init(context.Background(), e.t.TempDir(), landAll(e.opts()))
	if err != nil {
		e.t.Fatalf("init: %v", err)
	}
	steady(e.t, e.store, b.Address())
	return b
}

// landAll is o with the policy that lands every sender's messages in inbox/:
// the tests that use it are of the server, not of where the client lands
// messages.
func landAll(o client.Options) client.Options {
	o.Policy = client.Policy{Unknown: client.LandInbox, Server: client.AdmitAll}
	return o
}

// heldMailbox makes a mailbox with the client's default policy, which holds messages
// from a sender it has not allowed.
func (e *env) heldMailbox() *client.Mailbox {
	e.t.Helper()
	b, err := client.Init(context.Background(), e.t.TempDir(), e.opts())
	if err != nil {
		e.t.Fatalf("init: %v", err)
	}
	return b
}

// certifiedMailbox makes and registers a mailbox under a certificate at
// once, as dromas init --offline does (client.Options.WorkingKey).
func (e *env) certifiedMailbox() *client.Mailbox {
	e.t.Helper()
	o := landAll(e.opts())
	o.WorkingKey = true
	b, err := client.Init(context.Background(), e.t.TempDir(), o)
	if err != nil {
		e.t.Fatalf("init under a certificate: %v", err)
	}
	steady(e.t, e.store, b.Address())
	return b
}

func send(t *testing.T, from, to *client.Mailbox, body string) *protocol.Receipt {
	t.Helper()
	r, err := from.Send(context.Background(), to.Address(), body)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	return &r.Receipt
}

func receive(t *testing.T, b *client.Mailbox) *client.Result {
	t.Helper()
	res, err := b.Receive(context.Background())
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	return res
}

func bodyOf(t *testing.T, d client.Delivery) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(d.Envelope.Body, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// identityOf loads a mailbox's identity key from its state directory, as an
// operator who stole it, or a test, would.
func identityOf(t *testing.T, b *client.Mailbox) *signer {
	t.Helper()
	k, err := os.ReadFile(filepath.Join(b.Dir(), "identity"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := protocol.ParseKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{key: key}
}

func TestEndToEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()

	body := "hello <b>&é☃ — a message is data"
	r := send(t, a, b, body)
	if len(r.ID) != 64 {
		t.Fatalf("receipt id %q", r.ID)
	}
	res := receive(t, b)
	if len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Fatalf("delivered %d, refused %v", len(res.Delivered), res.Refused)
	}
	d := res.Delivered[0]
	if got := bodyOf(t, d); got != body {
		t.Fatalf("body %q", got)
	}
	if d.Envelope.From != a.Address() || d.ID != r.ID {
		t.Fatal("wrong sender or id")
	}
	if in, err := os.ReadFile(filepath.Join(b.Dir(), "mail", "inbox", r.ID+".json")); err != nil || !bytes.Equal(in, d.Line) {
		t.Fatalf("inbox copy: %v", err)
	}
	if !bytes.Contains(d.Plaintext, []byte("<b>&")) {
		t.Fatal("the envelope is HTML-escaped")
	}

	// Acked: the mailbox is empty, and the client keeps the empty page's ETag;
	// its next poll sends it back and is 304, the interval in Retry-After.
	if res := receive(t, b); len(res.Delivered) != 0 {
		t.Fatal("delivered twice")
	}
	var polls []int
	e.setMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		if strings.HasSuffix(r.URL.Path, "/messages") {
			polls = append(polls, sw.status)
		}
	})
	if res := receive(t, b); res.PollAfter != int64(DefaultLimits().PollAfter) {
		t.Fatalf("a 304's interval is %d, want the Retry-After, %d", res.PollAfter, DefaultLimits().PollAfter)
	}
	if len(polls) != 1 || polls[0] != http.StatusNotModified {
		t.Fatalf("an empty poll after an empty one got %v, want [304]", polls)
	}
	e.setMiddle(nil)

	// A reply, the other way, PQ this time.
	send(t, b, a, "reply")
	if res := receive(t, a); len(res.Delivered) != 1 || bodyOf(t, res.Delivered[0]) != "reply" {
		t.Fatal("no reply")
	}
	// A message arriving after an empty poll is in the next.
	send(t, a, b, "second")
	if res := receive(t, b); len(res.Delivered) != 1 || bodyOf(t, res.Delivered[0]) != "second" {
		t.Fatal("the poll after an empty one missed a new message")
	}
}

// capture records the next send to mailbox path to, "/v1/<address>", as the
// client made it: its serials and its ciphertext.
func capture(e *env, to string) *sealed {
	got := &sealed{}
	e.setMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodPost && r.URL.Path == to+"/messages" && got.ciphertext == nil {
			q, err := protocol.ParseSendQuery(r.URL.RawQuery)
			if err != nil {
				e.t.Errorf("the client's send: %v", err)
			}
			got.SendQuery = q
			got.ciphertext, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(got.ciphertext))
		}
		next.ServeHTTP(w, r)
	})
	return got
}

// A send's 201 names the message it made, at the path its recipient fetches
// it from (RFC 9110 §15.3.2); a retry's 200 makes nothing, and names nothing.
func TestASendNamesTheMessageItMade(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()
	req := e.sealTo(b)
	made := e.do(http.MethodPost, "/v1/"+b.Address().String()+"/messages", req, e.pass(a))
	var r protocol.Receipt
	if err := json.Unmarshal(made.body, &r); err != nil || made.status != http.StatusCreated {
		t.Fatalf("send: %d %s", made.status, made.body)
	}
	at := made.header.Get("Location")
	if at != "/v1/"+b.Address().String()+"/messages/"+r.ID {
		t.Fatalf("Location %q, receipt %s", at, r.ID)
	}
	got := e.do(http.MethodGet, at, nil, e.pass(b))
	if got.status != http.StatusOK || got.header.Get("Content-Type") != protocol.CiphertextContentType || !bytes.Equal(got.body, req.ciphertext) {
		t.Fatalf("fetching the Location: %d %v", got.status, got.header)
	}
	if retry := e.do(http.MethodPost, "/v1/"+b.Address().String()+"/messages", req, e.pass(a)); retry.status != http.StatusOK || retry.header.Get("Location") != "" {
		t.Fatalf("retry: %d, Location %q", retry.status, retry.header.Get("Location"))
	}
}

// While the message is unacked, a post of its bytes gets the receipt held,
// from any sender; once it is acked nothing of it is kept, and the same bytes
// are a new message, which the reader skips, and acks (PROTOCOL.md §11.10 step 6,
// §12.3 check 8).
func TestRetryGetsOriginalReceipt(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
	sent := capture(e, "/v1/"+b.Address().String())
	r := send(t, a, b, "once")
	e.setMiddle(nil)

	for _, from := range []*client.Mailbox{a, c} {
		retry := e.do(http.MethodPost, "/v1/"+b.Address().String()+"/messages", *sent, e.pass(from))
		var again protocol.Receipt
		if err := json.Unmarshal(retry.body, &again); err != nil || retry.status != http.StatusOK || again != *r {
			t.Fatalf("a post of the bytes held: %d %s, want 200 and %+v", retry.status, retry.body, *r)
		}
	}
	if res := receive(t, b); len(res.Delivered) != 1 {
		t.Fatalf("delivered %d, want 1", len(res.Delivered))
	}
	// A send after the ack is received at a later millisecond, as any is: one
	// in the same millisecond has the first message's mark, and is kept out
	// of memory while that message's tomb waits for the feed (index.insert).
	e.clock.Add(time.Millisecond)
	e.want(e.do(http.MethodPost, "/v1/"+b.Address().String()+"/messages", *sent, e.pass(a)), http.StatusCreated, "")
	// The reader skips an id it has taken, and acks it.
	if res := receive(t, b); len(res.Delivered) != 0 {
		t.Fatalf("the same bytes after the ack were delivered again: %d", len(res.Delivered))
	}
	// The feed's echo of the first message's deletion can take the later
	// message's tomb, and count it until its own deletion arrives
	// (index.deleted): the count is held once the feed has caught up.
	settle(t, e)
	if n, err := e.store.Count(t.Context(), b.Address()); err != nil || n != 0 {
		t.Fatalf("after the reader's drain the mailbox holds %d, %v; want none", n, err)
	}
}

// A new prekey comes under a new certificate: the pass the mailbox held before
// it, which the server had taken, is refused.
func TestPassRefusedAfterRekey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	// A mailbox its identity signs for keeps its signer at a new prekey, and
	// the pass the identity signed before is still the mailbox's.
	i := e.mailbox()
	before := e.pass(i)
	if _, err := i.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.want(e.do(http.MethodGet, "/v1/"+i.Address().String()+"/messages", nil, before), http.StatusOK, "")
	// A mailbox under a certificate renews with a new certificate, and a
	// pass under the one before is not current.
	b := e.certifiedMailbox()
	receive(t, b)
	// A pass under the certificate in use, as the mailbox signs one.
	pass := func() string { return e.pass(b) }
	old := pass()
	messages := "/v1/" + b.Address().String() + "/messages"
	e.want(e.do(http.MethodGet, messages, nil, old), http.StatusOK, "")
	if _, err := b.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pass() == old {
		t.Fatal("a new prekey did not bring a new pass")
	}
	e.want(e.do(http.MethodGet, messages, nil, old), http.StatusUnauthorized, protocol.CodeCertificateSuperseded)
	e.want(e.do(http.MethodGet, messages, nil, pass()), http.StatusOK, "")
	// The client signing a new pass when one is refused is tested in
	// dromas-client.
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for _, c := range s[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				v |= byte(c - 'a' + 10)
			default:
				t.Fatalf("not hex: %q", s)
			}
		}
		b[i] = v
	}
	return b
}

// A mailbox whose prekey expired still works for its owner, and renews. (Senders
// refusing the expired prekey is tested in dromas-client.)
func TestRenewalAfterExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()
	e.clock.Add(protocol.MaxPrekeyLifetime)
	// Both renew: b for a prekey messages can be sent to, a for a certificate
	// with long enough left to sign messages under.
	for _, x := range []*client.Mailbox{a, b} {
		if _, err := x.Rekey(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	send(t, a, b, "after renewal")
	if res := receive(t, b); len(res.Delivered) != 1 {
		t.Fatal("no delivery after renewal")
	}
}

func TestRecoveryWithIdentityAlone(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()
	// A restored machine: the identity, nothing else. Its policy is its
	// Options' (landAll), which no file removed here holds.
	for _, g := range []string{"keys/prekeys/*", "keys/work/*", "state"} {
		names, _ := filepath.Glob(filepath.Join(b.Dir(), g))
		for _, n := range names {
			if err := os.Remove(n); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := b.Rekey(context.Background()); err != nil {
		t.Fatal(err)
	}
	send(t, a, b, "after recovery")
	if res := receive(t, b); len(res.Delivered) != 1 {
		t.Fatal("no delivery after recovery")
	}
}

// A drain of more than a page lists again once it has taken the oldest page
// (PROTOCOL.md §11.11): every message is delivered, oldest first.
func TestPagination(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()
	const n = pageSize + 5
	for i := range n {
		send(t, a, b, strings.Repeat("x", i))
		e.clock.Add(time.Millisecond) // oldest first is by receipt time, then id
	}
	res := receive(t, b)
	if len(res.Delivered) != n {
		t.Fatalf("delivered %d, want %d", len(res.Delivered), n)
	}
	// Oldest first.
	for i, d := range res.Delivered {
		if got := bodyOf(t, d); len(got) != i {
			t.Fatalf("message %d out of order", i)
		}
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("mailbox_full", func(t *testing.T) {
		l := relaxed()
		l.MailboxCap = 2
		e := newEnv(t, l)
		a, b, c := e.mailbox(), e.mailbox(), e.mailbox()
		send(t, a, b, "1")
		send(t, c, b, "2")
		_, err := c.Send(ctx, b.Address(), "3")
		var ae *client.APIError
		if !errors.As(err, &ae) || ae.Problem.Code != protocol.CodeMailboxFull || ae.Status != 429 || ae.RetryAfter == 0 {
			t.Fatalf("send to a full mailbox: %v %+v", err, ae)
		}
		// The refusal says nothing of how many messages the mailbox stores.
		if strings.ContainsAny(ae.Problem.Detail+ae.Problem.Hint, "0123456789") {
			t.Fatalf("the refusal names a number: %+v", ae.Problem)
		}
		// Nothing is dropped to make room; the message waits in the outbox.
		receive(t, b)
		if rs, err := c.Flush(ctx); err != nil || len(rs) != 1 {
			t.Fatalf("flush: %v", err)
		}
	})
	t.Run("sends per day", func(t *testing.T) {
		l := relaxed()
		l.SendsPerDay, l.SendsBurst = 2, 2
		e := newEnv(t, l)
		a, b := e.mailbox(), e.mailbox()
		send(t, a, b, "1")
		send(t, a, b, "2")
		if _, err := a.Send(ctx, b.Address(), "3"); !limitedBy(err, protocol.QuotaSends) {
			t.Fatalf("third send: %v", err)
		}
	})
	t.Run("polls", func(t *testing.T) {
		// A burst of 10 (a new mailbox, or after a restart), then one more
		// every 50 s: a poll a minute never runs dry, one every 30 s does.
		l := relaxed()
		d := DefaultLimits()
		l.PollBurst, l.PollRefill = d.PollBurst, d.PollRefill
		e := newEnv(t, l)
		b := e.mailbox()
		for range 10 {
			receive(t, b)
		}
		_, err := b.Receive(ctx)
		var ae *client.APIError
		if !errors.As(err, &ae) || ae.Problem.Code != protocol.CodeRateLimited || ae.RetryAfter != 50*time.Second {
			t.Fatalf("eleventh poll at once: %v", err)
		}
		e.clock.Add(50 * time.Second)
		receive(t, b)
		for range 60 { // an hour of polls once a minute
			e.clock.Add(time.Minute)
			receive(t, b)
		}
		e.clock.Add(10 * 50 * time.Second) // full again
		for i := range 23 {                // 11.5 minutes
			e.clock.Add(30 * time.Second)
			if _, err := b.Receive(ctx); err != nil {
				t.Fatalf("poll %d every 30 s: %v", i, err)
			}
		}
		e.clock.Add(30 * time.Second)
		if _, err := b.Receive(ctx); codeOf(err) != protocol.CodeRateLimited {
			t.Fatalf("polls every 30 s outlasted the burst: %v", err)
		}
	})
}

// The Go client against this server: a block reaches the server, which
// refuses the blocked sender's next send for good and deletes nothing it
// holds, which the client drops on its drain (PROTOCOL.md §11.14); under "server allowed" a send to a new address tells the server
// first, so the reply is taken and a stranger's send is refused.
func TestTheGoClientsACL(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	a, b, c, stranger := e.heldMailbox(), e.heldMailbox(), e.heldMailbox(), e.heldMailbox()
	send(t, a, b, "waits on the server")
	if _, err := b.Block(ctx, a.Address()); err != nil {
		t.Fatal(err)
	}
	if n, err := e.store.Count(ctx, b.Address()); err != nil || n != 1 {
		t.Fatalf("after the block the mailbox holds %d messages, %v; want the one sent", n, err)
	}
	_, err := a.Send(ctx, b.Address(), "refused")
	if codeOf(err) != protocol.CodeSenderNotAllowed {
		t.Fatalf("a send from a blocked sender: %v", err)
	}
	o := e.opts() // b opened again under "server allowed"
	o.Policy = client.Policy{Unknown: client.LandHeld, Server: client.AdmitAllowed}
	b, err = client.Open(b.Dir(), o)
	if err != nil {
		t.Fatal(err)
	}
	send(t, b, c, "hello")
	send(t, c, b, "the reply")
	if _, err := stranger.Send(ctx, b.Address(), "refused"); codeOf(err) != protocol.CodeSenderNotAllowed {
		t.Fatalf("a stranger's send: %v", err)
	}
	if res := receive(t, b); len(res.Delivered) != 1 || len(res.Held) != 0 || len(res.Blocked) != 1 {
		t.Fatalf("b received %+v", res)
	}
	rec, err := e.store.Mailbox(ctx, b.Address())
	if err != nil || rec.ACL == nil || rec.ACL.Allow.Any || !rec.ACL.Allow.Has(c.Address()) || !rec.ACL.Deny.Has(a.Address()) || rec.ACL.Allow.Len() != 1 {
		t.Fatalf("the record holds %+v, %v", rec.ACL, err)
	}
}
