// Package server is dromas-server's HTTP API (PROTOCOL.md §11, the status map
// in §11.3) over a Store.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/smithy-go/logging"
	"github.com/dchest/siphash"
	"github.com/valkey-io/valkey-go"
	"golang.org/x/sync/singleflight"

	"github.com/dromas-dev/dromas-client/protocol"
)

// Config configures a Server.
type Config struct {
	Store  Store
	Limits Limits
	Now    func() time.Time // time.Now if nil
	Log    *log.Logger      // no access log if nil
	// Ready, when set, reports whether the store's feed is synced; until it
	// is, and while it is unsynced, every call is answered 503 rather than
	// wrong (ARCHITECTURE.md § Startup).
	Ready func() bool
	// TrustedProxies are the peers whose X-Forwarded-For names the client
	// (clientIP): behind a reverse proxy every request arrives from the
	// proxy's address. From any other peer the header is ignored. None:
	// the peer is always the client.
	TrustedProxies []netip.Prefix
	// Names are the names clients call this server by: the host of its URL,
	// lowercase, with a port only when that is neither 80 nor 443. A pass is
	// taken only on a request whose Host, written so, is one of them
	// (PROTOCOL.md §8). None: any Host
	// is taken, which is for the dev server and tests only, since a pass
	// made for another server would then pass here.
	Names []string
	// IdentityTypes are the identity key types this server registers: some
	// of protocol.IdentityTypes, ssh-ed25519 among them, since that is the
	// one every client makes and verifies (PROTOCOL.md §4.1). None: every type
	// this build verifies.
	IdentityTypes []string
	// SiteBackend, when set, is the web server every request outside /v1/
	// and /to/, the API's and the link page's, is passed to (SiteBackend,
	// siteProxy). None: those paths are 404.
	SiteBackend *url.URL
	// Metrics, when set, count what the server does and refuses
	// (NewMetrics). None: nothing is counted.
	Metrics *Metrics
	// Policy is the server's version policy at start (PROTOCOL.md §11.17),
	// which GET /v1/ answers with the server's own members and every request
	// under /v1/ is held to (versioned), and which its file's Reloader
	// replaces (Server.VersionPolicy); its caller holds it to
	// protocol.ServerDocument.Check (ReadVersionPolicy). Its
	// max_certificate_lifetime_seconds is Limits'. None: no floor, no deprecation,
	// no sunset and no latest version.
	Policy protocol.ServerDocument
	// Shard is the part of the addresses this process answers for, when the
	// reverse proxy in front routes each mailbox's calls by its address
	// (owned). The zero Shard is every address.
	Shard Shard
	// Valkey, when set, is the store every process of the deployment
	// shares, which keeps each sender's sends a day so that a sender has
	// one budget across them (sharedBuckets). None: each process counts its
	// own.
	Valkey valkey.Client
	// sharedWait, when set, bounds each call to Valkey in place of
	// SharedWait: for a test of what the store holds, not of how fast it
	// answers.
	sharedWait time.Duration
}

// Server is the API.
type Server struct {
	store Store
	// lim is the limits in force, swapped whole by its Reloader (setLimits).
	lim atomic.Pointer[Limits]
	// config is held while the limits or the policy are put in force, which
	// both make the server's document.
	config  sync.Mutex
	now     func() time.Time
	log     *log.Logger
	ready   func() bool
	proxies []netip.Prefix
	names   []string
	shard   Shard
	// identityTypes are the identity key types a mailbox may register with.
	identityTypes []string
	site          http.Handler
	metrics       *Metrics
	policy        atomic.Pointer[protocol.ServerDocument] // swapped whole by its Reloader

	polls    *buckets     // per mailbox: every list
	polled   *buckets     // per mailbox whose account lifts its polls: at AccountPollRefill
	regs     addressLimit // registrations
	sendIPs  addressLimit // sends, before their pass
	misses   addressLimit // reads of the mailboxes table that found no mailbox, and checks that failed
	requests addressLimit // every call with no pass this process has checked, and every request no route matches
	bodies   *openBodies  // the bodies open at once on calls that are their address's
	calls    *buckets     // per mailbox: its calls with its pass that no other budget counts
	receives *buckets     // per mailbox: new messages it takes
	lifted   *buckets     // per mailbox whose account lifts its new messages: at AccountReceiveRefill
	drained  *buckets     // per mailbox: its fetches of held messages
	sends    *buckets     // per sender, a number a day
	renewals *buckets     // per mailbox, a number a day: renewals by its current signer
	certs    *buckets     // per mailbox, a number a day: renewals under a later certificate, which only its identity can make
	raises   *buckets     // per mailbox, a number a day: raises of its revocation of certificates, which only its identity can make
	// inFlight counts the sends let past the mailbox cap and not yet stored, by
	// the recipient's first byte (reserveCaps).
	inFlight [256]inFlight
	// holds is the list each mailbox has held, holding counts them (list),
	// and stopping is closed once it stops (StopHolds), which answers every
	// one.
	holds    holds
	holding  atomic.Int64
	stopping chan struct{}
	stopOnce sync.Once
	// purges are the deletes of what is left of revoked mailboxes in flight, one
	// per address (purge). Never DoChan (reads).
	purges singleflight.Group
	// posts are the posts of one ciphertext to one mailbox naming one
	// statement, by its hash, in flight at once, from any sender (send): one
	// call, which the others wait for. Never
	// DoChan (reads).
	posts singleflight.Group
	// reads are the reads of mailbox records in flight (lookup), one per
	// address, which lookups of it made meanwhile share. Never DoChan: with
	// a caller waiting on its channel, a panic in the shared function is
	// raised again on a goroutine of its own, which ends the process.
	reads singleflight.Group
	// largeRead is the one allowance for reading a send past the free
	// cap's size, held until the send is answered. Only a sender whose own
	// cap is larger ever asks for it.
	largeRead chan struct{}

	// passes remembers the pass each mailbox showed last (pass.go).
	passes *passes
}

// New returns a Server.
func New(c Config) *Server {
	s := &Server{
		store:         c.Store,
		now:           c.Now,
		log:           redacting(c.Log),
		ready:         c.Ready,
		proxies:       c.TrustedProxies,
		names:         c.Names,
		shard:         c.Shard,
		identityTypes: c.IdentityTypes,
		metrics:       c.Metrics,
		polls:         newBuckets(string(protocol.QuotaPolls), 0, 0),
		polled:        newBuckets(string(protocol.QuotaPolls), 0, 0),
		regs:          newAddressLimit(protocol.QuotaRegistrations, protocol.QuotaRegistrationsRange, "registrations"),
		sendIPs:       newAddressLimit(protocol.QuotaSendsBeforePass, protocol.QuotaSendsBeforePassRange, "sends"),
		misses:        newAddressLimit(protocol.QuotaMisses, protocol.QuotaMissesRange, "calls"),
		requests:      newAddressLimit(protocol.QuotaRequests, protocol.QuotaRequestsRange, "calls"),
		bodies:        newOpenBodies(),
		calls:         newBuckets(string(protocol.QuotaCalls), 0, 0),
		receives:      newBuckets(string(protocol.CodeMailboxRateLimited), 0, 0),
		lifted:        newBuckets(string(protocol.CodeMailboxRateLimited), 0, 0),
		drained:       newBuckets(string(protocol.CodeFetchRateLimited), 0, 0),
		sends:         newBuckets(string(protocol.QuotaSends), 0, 0),
		renewals:      newBuckets(string(protocol.QuotaRenewals), 0, 0),
		certs:         newBuckets(string(protocol.QuotaCertificates), 0, 0),
		raises:        newBuckets(string(protocol.QuotaCertificateRevocations), 0, 0),
		largeRead:     make(chan struct{}, 1),
		passes:        newPasses(),
		stopping:      make(chan struct{}),
	}
	if s.now == nil {
		s.now = time.Now
	}
	if c.Valkey != nil {
		s.sends.shared = newSharedBuckets(c.Valkey, s.sends.name, s.log, s.metrics)
		if c.sharedWait > 0 {
			s.sends.shared.wait = c.sharedWait
		}
	}
	s.setLimits(c.Limits, &c.Policy)
	if len(s.identityTypes) == 0 {
		s.identityTypes = protocol.IdentityTypes()
	}
	s.metrics.watch(s)
	if c.SiteBackend != nil {
		s.site = s.siteProxy(c.SiteBackend)
	}
	return s
}

// limits is the limits in force, a copy: a reload swaps them whole, so one
// read sees one file.
func (s *Server) limits() Limits { return *s.lim.Load() }

// setLimits puts l in force: every bucket takes its size from l, and the
// server's document is policy, or the one in force where policy is nil, with
// l's longest certificate.
func (s *Server) setLimits(l Limits, policy *protocol.ServerDocument) {
	s.config.Lock()
	defer s.config.Unlock()
	if policy == nil {
		policy = s.policy.Load()
	}
	s.lim.Store(&l)
	for _, b := range []struct {
		bs    *buckets
		n     int
		every time.Duration
	}{
		{s.polls, l.PollBurst, l.PollRefill},
		{s.polled, l.PollBurst, l.liftedPolls()},
		{s.calls, l.CallBurst, l.CallRefill},
		{s.receives, l.ReceiveBurst, l.ReceiveRefill},
		{s.lifted, l.ReceiveBurst, l.liftedReceives()},
		{s.drained, l.DrainBurst, l.DrainRefill},
	} {
		b.bs.resize(b.n, b.every)
	}
	s.requests.resize(l.RequestBurst, l.RequestRefill, l.RangeRequestBurst, l.RangeRequestRefill)
	s.regs.resize(perPeriods(l.RegistrationsPerHour, l.RangeRegistrationsPerHour, time.Hour))
	s.sendIPs.resize(perPeriods(l.SendsPerMinutePerIP, l.RangeSendsPerMinute, time.Minute))
	s.misses.resize(perPeriods(l.MissesPerMinute, l.RangeMissesPerMinute, time.Minute))
	s.sends.resize(perPeriod(l.SendsBurst, l.SendsPerDay, day))
	s.renewals.resize(perPeriod(l.RenewalsBurst, l.RenewalsPerDay, day))
	s.certs.resize(perPeriod(l.CertificatesBurst, l.CertificatesPerDay, day))
	s.raises.resize(perPeriod(l.CertificateRevocationsBurst, l.CertificateRevocationsPerDay, day))
	d := policyOf(*policy, l)
	s.policy.Store(&d)
}

// wildcard is a wildcard in a route's pattern.
var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// route is one of the API's routes: its pattern, its handler, and whose pass
// this process has checked makes a call on it its mailbox's at the gate.
type route struct {
	pattern string
	h       func(http.ResponseWriter, *http.Request) error
	pass    passRule
}

// passRule is whose checked pass makes a call its mailbox's at the gate, on a
// route that checks the pass before it does anything else.
type passRule int

const (
	// passNone: none. The route reads its pass, if it takes one, after its
	// body, or takes none: the read of a mailbox, which is public, among them.
	passNone passRule = iota
	// passAnyMailbox: the pass's own mailbox's, whichever mailbox the path names: a
	// send, which a mailbox makes to another.
	passAnyMailbox
	// passPathMailbox: only the pass of the mailbox the path names: the calls a mailbox
	// makes about itself, which answer that mailbox's state before they look at
	// a pass (dromas-dev/dromas-server#74).
	passPathMailbox
)

// routes are the API's, each the client repo's api/openapi.yaml gives
// (TestTheRoutesAreTheDescriptions).
func (s *Server) routes() []route {
	return []route{
		{"GET " + protocol.DocumentPath + "{$}", s.document, passNone}, // it takes no pass
		{"GET /v1/{address}", s.getMailbox, passNone},                  // it takes no pass
		{"PUT /v1/{address}", s.register, passNone},                    // its pass is read after its body
		{"PUT /v1/{address}/prekey", s.prekey, passNone},               // its pass is read after its body
		{"PUT /v1/{address}/revocation", s.revoke, passNone},
		{"GET /v1/{address}/revocation", s.getRevocations, passNone},
		{"PUT /v1/{address}/acl", s.putACL, passPathMailbox},
		{"GET /v1/{address}/acl", s.getACL, passPathMailbox},
		{"PUT /v1/{address}/account", s.adopt, passPathMailbox},
		{"DELETE /v1/{address}/account", s.leave, passPathMailbox},
		{"POST /v1/{address}/messages", s.send, passAnyMailbox},
		{"GET /v1/{address}/messages", s.list, passPathMailbox},
		{"GET /v1/{address}/messages/{id}", s.fetch, passPathMailbox},
		{"DELETE /v1/{address}/messages/{id}", s.ack, passPathMailbox},
	}
}

// linkRoute is the page a mailbox's link opens, the server's one route outside
// /v1/, under /to/, which is the server's too; a site, when there is one,
// answers the rest.
const linkRoute = "GET " + protocol.LinkPath + "{address}"

// Handler returns the API's routes, the page a mailbox's link opens, and the
// site, if there is one. Every answer is paced, and every request is counted
// before anything is done for it (LIMITS.md, rule 1): each handler is put on
// its router by mount, through the gate, and a request no route answers is
// counted instead by unrouted. Both pages are answered before the API is
// ready, since neither reads a store. Every request under /v1/ is held to
// the version policy first (versioned): one of a retired version is counted
// and answered there, before any route is matched.
func (s *Server) Handler() http.Handler {
	api := http.NewServeMux()
	for _, r := range s.routes() {
		s.mount(api, r.pattern, r.pass, s.owned(s.whenReady(s.handle(r.h))))
	}
	link := http.NewServeMux()
	s.mount(link, linkRoute, passNone, s.linkPage())
	mux := http.NewServeMux()
	s.subtree(mux, protocol.LinkPath, link, func(h http.Handler) http.Handler { return h })
	s.subtree(mux, "/v1/", api, func(h http.Handler) http.Handler { return notStored(s.versioned(h)) })
	if s.site != nil {
		s.mount(mux, "/", passNone, s.site)
	}
	return s.paced(s.observed(s.dated(s.unrouted(mux))))
}

// mount puts h on mux at pattern behind the gate, so the request is counted
// before h does anything for it. It is how every handler reaches a router:
// unrouted takes a request as routed only to a handler mount or subtree put
// there.
func (s *Server) mount(mux *http.ServeMux, pattern string, pass passRule, h http.Handler) {
	h = s.gate(pass, h)
	if strings.Contains(pattern, " "+protocol.DocumentPath+"{address}") {
		h = s.addressed(h)
	}
	mux.Handle(pattern, registered{h})
}

// namesAddress reports whether a first segment under /v1/ names an address:
// it begins with an ASCII letter and "_" (PROTOCOL.md §11.2).
func namesAddress(seg string) bool {
	return len(seg) >= 2 && seg[1] == '_' && ('a' <= seg[0] && seg[0] <= 'z' || 'A' <= seg[0] && seg[0] <= 'Z')
}

// addressed answers a request under /v1/ whose first segment is no address's,
// ahead of the gate, as the router answers a request no route matches:
// counted (spendRequest), then the plain 404. A segment that begins with a
// letter and "_" names an address, and its route judges its form (pathAddr:
// d_ is the one form); any other is an unknown route.
func (s *Server) addressed(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !namesAddress(r.PathValue("address")) {
			if p := s.spendRequest(r); p != nil {
				writeProblem(w, p)
				return
			}
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// subtree puts the router inner on mux at prefix, wrapped by wrap: its
// routes are mounted on it, and it counts a request none of them answers
// itself (unrouted).
func (s *Server) subtree(mux *http.ServeMux, prefix string, inner *http.ServeMux, wrap func(http.Handler) http.Handler) {
	mux.Handle(prefix, registered{wrap(s.unrouted(inner))})
}

// gate counts a request its route answers, before the route does anything
// for it (LIMITS.md, rule 1). A call that is its mailbox's (boxsCall) goes on to
// spend the mailbox's budgets. Every other spends one of its address's flood
// budget first (spendRequest): a call with no pass, and one with a pass the
// process has not checked, which costs a parse and up to two signature
// checks to find out whose it is (dromas-dev/dromas-server#67,
// dromas-dev/dromas-client#269). Until its pass is checked, a call is
// its address's, and one with a body takes a place among the bodies its
// address has open until its route has answered (openBody).
func (s *Server) gate(pass passRule, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a, ok := s.boxsCall(pass, r); ok {
			r = r.WithContext(context.WithValue(r.Context(), gateKey{}, a))
		} else {
			if p := s.spendRequest(r); p != nil {
				writeProblem(w, p)
				return
			}
			if r.ContentLength != 0 { // a body: its length, or -1, of one with none given
				closeBody, p := s.openBody(r)
				if p != nil {
					writeProblem(w, p)
					return
				}
				defer closeBody()
			}
		}
		h.ServeHTTP(w, r)
	})
}

// openBody takes a place for the body of a call that is its address's, under
// Limits.MaxBodiesBeforePass of its IPv4 address or IPv6 /64 and
// Limits.MaxBodiesBeforePassPerRange of its IPv6 /48
// (dromas-dev/dromas-server#204), and returns what gives it back. A route
// reads such a body before it checks any pass, so the place bounds what one
// address holds that way while a slow body arrives (paced). Past either it
// is 503, as a long poll past its range's share is: a bound on what is open
// at once, never a rate.
func (s *Server) openBody(r *http.Request) (func(), *problem) {
	closeBody, refused := s.bodies.open(s.clientIP(r), s.limits().MaxBodiesBeforePass, s.limits().MaxBodiesBeforePassPerRange)
	s.metrics.body(refused)
	if refused != "" {
		p := fail(protocol.CodeUnavailable, "retry later", "too many requests with a body from this address are open at once")
		if refused == refusedRange {
			p = fail(protocol.CodeUnavailable, "retry later", "too many requests with a body from this address's IPv6 /48 are open at once")
		}
		p.retryAfter = retryLater
		return nil, p
	}
	s.metrics.bodyOpen(1)
	return func() {
		closeBody()
		s.metrics.bodyOpen(-1)
	}, nil
}

// boxsCall reports whether a call is its mailbox's at the gate: it carries a
// pass this process has checked, to a route that takes that mailbox's pass
// (pass), and the mailbox is live in this process's memory (live). All this
// reads is the Authorization line, its hash, and lookups in memory, which
// cost what reading its bytes does. Whether the pass is by the mailbox's
// current signer, the route's own check of it says (checkPass). It returns
// the mailbox, which the gate puts on the request's context (gateMailbox).
func (s *Server) boxsCall(pass passRule, r *http.Request) (protocol.Address, bool) {
	if pass == passNone {
		return protocol.Address{}, false
	}
	a, ok := s.checked(r)
	if !ok || pass == passPathMailbox && r.PathValue("address") != a.String() {
		return protocol.Address{}, false
	}
	return a, s.live(a)
}

type gateKey struct{}

// gateMailbox is the mailbox whose call the gate took r as (boxsCall), if it
// took it as one: such a call spent none of its address's flood budget.
func gateMailbox(r *http.Request) (protocol.Address, bool) {
	a, ok := r.Context().Value(gateKey{}).(protocol.Address)
	return a, ok
}

// refusedForm answers a call its route refuses for its path or its query,
// before the route has spent anything for it (pathAddr, and a list's wait).
// A call the gate took as its mailbox's spent nothing there, so
// it spends one of the mailbox's calls first, and past them is refused for
// that instead (LIMITS.md, rule 1); any other was counted at the gate.
func (s *Server) refusedForm(r *http.Request, err error) error {
	if a, ok := gateMailbox(r); ok {
		if spent := s.spendOwner(r.Context(), a); spent != nil {
			return spent
		}
	}
	return err
}

// live reports whether this process's memory holds mailbox a as live, with no
// read of a store: loaded (Held), or its record in the cache (Known), and
// active: not revoked, its current signer not one its identity revoked.
// Memory is what the feed keeps current, so a change made through another
// process counts as one made here. A mailbox memory does not hold is not live
// here: its call spends its address's flood budget, and its route reads it.
func (s *Server) live(a protocol.Address) bool {
	if st, ok := s.store.Held(a); ok {
		return st.State == Active && !st.Listed
	}
	b, ok := s.store.Known(a)
	if !ok || b == nil || b.State != Active {
		return false
	}
	listed, err := b.listed(b.Rank)
	return err == nil && !listed
}

// checked returns the mailbox whose pass the call carries, on one Authorization
// line, if this process has checked that pass and it has not run out: a
// lookup in memory by the value's hash, with nothing parsed.
func (s *Server) checked(r *http.Request) (protocol.Address, bool) {
	auth, one := authorization(r)
	if !one || auth == "" || len(auth) > protocol.MaxPassAuthorization {
		return protocol.Address{}, false
	}
	return s.passes.known(sha256.Sum256([]byte(auth)), s.now())
}

// unrouted spends the caller's flood budget for a request no route of mux
// answers, before mux answers it itself: 404, 405, a redirect, or a 400 to a
// request for *, which reaches the handler (HTTPServer)
// (spendRequest).
func (s *Server) unrouted(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !routed(mux, r) {
			if p := s.spendRequest(r); p != nil {
				writeProblem(w, p)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// routed reports whether one of mux's routes answers r: whether the handler
// ServeMux.Handler finds for it, the one ServeHTTP calls, is one mount or
// subtree put there, not one the router makes itself (a redirect, a 404 or
// a 405). So nothing here copies how ServeMux matches, cleans or redirects a
// path.
func routed(mux *http.ServeMux, r *http.Request) bool {
	h, _ := mux.Handler(r)
	_, ok := h.(registered)
	return ok
}

// registered marks each handler mount or subtree puts on a router, and only
// those.
type registered struct{ http.Handler }

// HTTPServer is the API's HTTP server, at addr, with h as its handler. It
// reads a request's head in at most l.HeadTimeout and to l.HeadBytes, no
// further, before any handler sees it, and so before any count (LIMITS.md,
// rule 1); every request after its head reaches h, OPTIONS * among them,
// which net/http would otherwise answer itself, uncounted
// (dromas-dev/dromas-server#75). An idle keep-alive connection is closed
// after idle.
func HTTPServer(addr string, h http.Handler, l Limits, idle time.Duration) *http.Server {
	return &http.Server{
		Addr:                         addr,
		Handler:                      h,
		ReadHeaderTimeout:            l.HeadTimeout,
		MaxHeaderBytes:               l.HeadBytes,
		IdleTimeout:                  idle,
		DisableGeneralOptionsHandler: true,
	}
}

// HTTPServer is the API's HTTP server for s, at addr: HTTPServer with s's
// handler and limits, which answers every list s holds 304 at once when it
// shuts down (StopHolds, by http.Server.RegisterOnShutdown), so its clients
// list again at once and Shutdown waits for none of them.
func (s *Server) HTTPServer(addr string, idle time.Duration) *http.Server {
	srv := HTTPServer(addr, s.Handler(), s.limits(), idle)
	srv.RegisterOnShutdown(s.StopHolds)
	return srv
}

// notStored marks every answer of the API as one no cache may keep. What a
// mailbox's identity, prekey or revocation is can change at any moment, and an
// answer served again from a cache would be this server's word outliving the
// fact: a prekey that was replaced, or a mailbox that has since been revoked. A
// 410 is cacheable by default (RFC 9110 §15.5.11), so this is said outright.
// Each answer also carries the browser headers of apiHeaders. no-store, and
// apiHeaders' frame-ancestors 'none' and nosniff, are what OWASP's REST
// Security Cheat Sheet gives an API; default-src 'none' and Referrer-Policy
// are of its table of headers for an answer rendered as HTML
// (read 2026-11-19).
func notStored(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		apiHeaders(w.Header())
		h.ServeHTTP(w, r)
	})
}

// apiHeaderFields are what a browser is told of an API answer, which is never
// a page: render nothing it names and frame it nowhere (a CSP of
// default-src 'none', frame-ancestors 'none'), never sniff its type, and
// send no Referer from it. Their sources are notStored's. A client of the
// API reads none of them. A 304 carries none of them (notModified.write).
var apiHeaderFields = [...][2]string{
	{"Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
}

// apiHeaders sets apiHeaderFields.
func apiHeaders(h http.Header) {
	for _, f := range apiHeaderFields {
		h.Set(f[0], f[1])
	}
}

// dated dates every answer by the server's own clock, the one its checks
// read, as the answer's head is written (datedWriter), so an answer made after
// a long body or a hold says what the clock read when it was made: RFC 9110
// §6.6.1 has a server generate Date as close as it can to when it generates
// the answer. A client compares that date with its own clock at every answer
// and stops where they differ by more than protocol.PassSkew (PROTOCOL.md
// §12.1), and a refusal for a time is how this clock's reading is told. Every
// check here is exact at this clock, and a client makes what it sends with
// room for a clock that is off (PROTOCOL.md §3.4), so a refusal for a time is
// nearly always a clock that is off by more.
func (s *Server) dated(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(&datedWriter{ResponseWriter: w, now: s.now}, r)
	})
}

// datedWriter sets the answer's Date to the clock now as its head is
// written: at the WriteHeader of its final status, or at its first Write, which
// writes a head of 200. Whatever Date the handler set is replaced, a site's
// own among them, so an answer carries one (a field that is not a list is
// never sent twice, RFC 9110 §5.3).
type datedWriter struct {
	http.ResponseWriter
	now  func() time.Time
	done bool
}

func (w *datedWriter) WriteHeader(code int) {
	if code >= http.StatusOK { // an interim answer's head is not the answer's
		w.date()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *datedWriter) Write(b []byte) (int, error) {
	w.date()
	return w.ResponseWriter.Write(b)
}

func (w *datedWriter) date() {
	if !w.done {
		w.done = true
		w.Header().Set("Date", w.now().UTC().Format(http.TimeFormat))
	}
}

// Unwrap lets http.ResponseController reach the connection.
func (w *datedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// whenReady answers 503 while the store cannot show that its memory is
// current: until its feed is synced, and while it is unsynced. A
// poll answered then could read a count of zero that is not true.
func (s *Server) whenReady(h http.Handler) http.Handler {
	if s.ready == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.ready() {
			p := fail(protocol.CodeUnavailable, "retry later", "the server cannot show that what it holds is current")
			p.retryAfter = retryLater
			writeProblem(w, p)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// clientIP is the address per-IP limits key on: for a request from a trusted
// proxy, the last address in its X-Forwarded-For, the one that proxy wrote
// of the peer it took the call from (nginx's $proxy_add_x_forwarded_for and
// Go's httputil.ReverseProxy both append it, and nginx can set it alone);
// otherwise, or when that entry is not an address, the peer's own. Entries
// before the last were written by whoever called the proxy, and are never
// read. Every X-Forwarded-For line is one list (RFC 9110 §5.3), with spaces
// and tabs around each entry (OWS, §5.6.3).
func (s *Server) clientIP(r *http.Request) string {
	if s.fromProxy(r) {
		list := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		if i := strings.LastIndexByte(list, ','); i >= 0 {
			list = list[i+1:]
		}
		if ip, err := netip.ParseAddr(textproto.TrimString(list)); err == nil {
			return ip.WithZone("").String()
		}
	}
	return peerHost(r)
}

// fromProxy reports whether the request's peer is one of the trusted
// proxies, whose headers about the client are believed: read as the limits
// read an address (hostAddr), since a prefix contains no address with a zone.
func (s *Server) fromProxy(r *http.Request) bool {
	peer, ok := hostAddr(peerHost(r))
	return ok && slices.ContainsFunc(s.proxies, func(p netip.Prefix) bool { return p.Contains(peer) })
}

// peerHost is the address of the request's peer, without its port.
func peerHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// retryLater is the Retry-After of a 503.
const retryLater = time.Minute

// handle adapts a handler that returns its error as a problem, or as a GET's
// 304 (notModified, from conditions).
func (s *Server) handle(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := h(w, r)
		if err == nil {
			return
		}
		if n, ok := errors.AsType[*notModified](err); ok {
			n.write(w)
			return
		}
		var p *problem
		if !errors.As(err, &p) {
			if r.Context().Err() != nil && errors.Is(err, r.Context().Err()) {
				// The caller went away, a read on its request's context (its
				// writes are detached): no answer reaches it, so none is
				// written, and the request is recorded as nginx records one,
				// 499 (statusGone). http.ErrAbortHandler ends it with
				// nothing sent.
				noteGone(w)
				panic(http.ErrAbortHandler)
			}
			what := "internal error"
			if IsThrottle(err) {
				what = "store throttled" // S3 slowing it down, or the SDK's retry quota
			}
			if s.log != nil {
				s.log.Printf("%s: %v", what, err)
			}
			p = fail(protocol.CodeUnavailable, "retry later", "the server could not complete the request")
			p.retryAfter = retryLater
		}
		writeProblem(w, p)
	}
}

// paced holds every request's body and every answer to Limits.BodyTimeout
// and Limits.BodyMinRate (dromas-dev/dromas-server#7): a deadline that
// starts at BodyTimeout and grows a second for each BodyMinRate bytes
// moved, so a slow link that keeps sending is let through, and a peer that
// stops is cut off. It is the outermost wrapper, so no answer goes without
// it: a refusal at the gate, the router's own, the link page's, a site's
// (dromas-dev/dromas-server#31, #77). A body the handler leaves unread is
// drained by net/http before the answer is written, as go1.27's
// chunkWriter.writeHeader does unless the connection is to close after the
// answer, up to a bound of net/http's own. It reads with its own reader,
// which pacedBody never sees, so no byte of the drain moves the read
// deadline, the drain is cut there, and its cut is not counted. The answer
// then goes out, under a write deadline that runs from the later of when it
// is written and that read deadline (pacedBody.drained): it is set for each
// piece of each write the handler makes (pacedWriter), and once more as the
// handler returns, for an answer with no body or a body's last bytes, which
// net/http writes then (#82). Off when either is zero.
func (s *Server) paced(h http.Handler) http.Handler {
	if s.limits().BodyTimeout <= 0 || s.limits().BodyMinRate <= 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		start := time.Now()
		var body *pacedBody // nil for a request with no body
		if r.Body != nil && r.Body != http.NoBody {
			body = &pacedBody{ReadCloser: r.Body, rc: rc, start: start, timeout: s.limits().BodyTimeout, rate: int64(s.limits().BodyMinRate), m: s.metrics, deadline: start.Add(s.limits().BodyTimeout)}
			_ = rc.SetReadDeadline(body.deadline)
			r.Body = body
		}
		h.ServeHTTP(&pacedWriter{ResponseWriter: w, rc: rc, body: body, timeout: s.limits().BodyTimeout, rate: int64(s.limits().BodyMinRate)}, r)
		_ = rc.SetWriteDeadline(body.drained(time.Now()).Add(s.limits().BodyTimeout))
	})
}

// pacedBody moves the read deadline on as a body's bytes arrive, while the
// body is open. The read that ends it does not: net/http has then begun its
// own read of the connection, for the next request, and a deadline set on it
// would cut that read and with it the context of every request still to
// come on the connection (dromas-dev/dromas-server#28).
type pacedBody struct {
	io.ReadCloser
	rc      *http.ResponseController
	start   time.Time
	got     int64
	timeout time.Duration
	rate    int64
	m       *Metrics
	// deadline is the read deadline set last, and ended whether a read has
	// returned the body's end or an error: after that, net/http drains
	// nothing of it.
	deadline time.Time
	ended    bool
	// mu guards deadline, ended and cut, whether a read was cut at the
	// deadline, for stalled, which a proxy's error handler calls while its
	// transport may still be reading the body on a goroutine of its own.
	mu  sync.Mutex
	cut bool
}

func (p *pacedBody) Read(b []byte) (int, error) {
	n, err := p.ReadCloser.Read(b)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got += int64(n)
	if n > 0 && err == nil {
		p.deadline = p.start.Add(p.timeout + time.Duration(p.got/p.rate)*time.Second)
		_ = p.rc.SetReadDeadline(p.deadline)
	}
	if err != nil {
		p.ended = true
	}
	// A chunked body cut off at the deadline after its last chunk's line, or
	// inside its trailer, is answered by net/http with an error of its own
	// that does not wrap the deadline's (go1.27.2 body.readTrailer): one that
	// comes at or past the deadline is the cut (#83), and so is one that
	// comes then for another reason, a peer that closes at that moment.
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(p.deadline) {
		err = fmt.Errorf("%w: %w", os.ErrDeadlineExceeded, err)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		p.cut = true
		p.m.bodyCut()
	}
	return n, err
}

// stalled reports whether the body was cut at its deadline, or has not
// ended and is past it: a read on another goroutine, a proxy's transport's,
// may not yet have returned the cut, which cancels the request's context
// as it happens (net/http's connReader), and so ends the proxy's round
// trip first.
func (p *pacedBody) stalled() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cut || !p.ended && !time.Now().Before(p.deadline)
}

// drained is when net/http's drain of what the handler left of the body ends
// at the latest, for an answer written at now: the read deadline, if the
// body is still open and that is later, and now otherwise. A write deadline
// runs from it, so the drain takes none of the answer's time (#82).
func (p *pacedBody) drained(now time.Time) time.Time {
	if p == nil {
		return now
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ended || !p.deadline.After(now) {
		return now
	}
	return p.deadline
}

// pacedWriter writes each write in pieces of at most rate bytes, setting
// the write deadline before each: the timeout from when the write began, or
// from when net/http's drain of the body ends at the latest
// (pacedBody.drained), which the first write that reaches the connection
// waits for, and a second for each rate bytes of it already written, as a
// read is credited only for the bytes it has read
// (dromas-dev/dromas-client#413 item 2). So a peer that takes none of an
// answer holds the connection the timeout and what the buffers between
// took, whatever the answer's size.
type pacedWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	body    *pacedBody
	timeout time.Duration
	rate    int64
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	start, n := p.body.drained(time.Now()), 0
	for {
		_ = p.rc.SetWriteDeadline(start.Add(p.timeout + time.Duration(int64(n)/p.rate)*time.Second))
		m, err := p.ResponseWriter.Write(b[n : n+int(min(int64(len(b)-n), p.rate))])
		n += m
		if err != nil || n == len(b) {
			return n, err
		}
	}
}

// Unwrap lets http.ResponseController reach the connection.
func (p *pacedWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// pathAddr reads the address in the URL path, "d_" and 64 characters of
// base64url: one mailbox has one URL, so any other form, another form's name
// or the bytes bare among them, is no address. Then it holds the query to params, the parameters the call takes
// (queryOf).
func pathAddr(r *http.Request, params ...string) (protocol.Address, error) {
	a, err := protocol.ParseAddress(r.PathValue("address"))
	if err != nil {
		return a, fail(protocol.CodeInvalidAddress, "an address is \"d_\" and 64 characters of base64url", "the path does not name an address")
	}
	if _, err := queryOf(r, params...); err != nil {
		return a, err
	}
	return a, nil
}

// queryOf reads the query of a call that takes params: each at most once,
// and no other (PROTOCOL.md §11.2). A parameter the call does not know, or one
// given twice, is refused as a member a body should not hold is, and named
// in member.
func queryOf(r *http.Request, params ...string) (map[string]string, error) {
	q, err := protocol.ParseQuery(r.URL.RawQuery, params...)
	if err != nil {
		return nil, queryProblem(err, "")
	}
	return q, nil
}

// queryProblem is the answer to a query a call does not take, with hint.
func queryProblem(err error, hint string) error {
	var qe *protocol.QueryError
	if !errors.As(err, &qe) || qe.Param == "" {
		return fail(protocol.CodeInvalidRequest, hint, "the query does not parse")
	}
	return fail(protocol.CodeInvalidRequest, hint, "the query parameter %s is not one this call takes, is given twice, or is not of its form", memberValue(qe.Param))
}

// decodeBody reads a JSON request body of at most limit bytes into v: exactly
// one object, no unknown fields.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	data, err := readBody(w, r, limit)
	if err != nil {
		return err
	}
	return decodeJSON(data, v)
}

// readBody reads the request's body whole, up to limit bytes.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		return nil, readProblem(err, fail(protocol.CodeContentTooLarge, "send less", "the request body is over %d bytes", limitValue(int(limit))))
	}
	return data, nil
}

// readProblem is the answer to a body that could not be read whole: past
// its cap, tooLarge; cut off at its deadline (paced), 408 (RFC 9110
// §15.5.9); anything else, a body that could not be read.
func readProblem(err, tooLarge error) error {
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		return tooLarge
	case errors.Is(err, os.ErrDeadlineExceeded):
		return bodyTimedOut()
	}
	return fail(protocol.CodeInvalidRequest, "", "the request body could not be read")
}

// bodyTimedOut is the answer to a body cut off at its deadline (paced): 408
// (RFC 9110 §15.5.9).
func bodyTimedOut() *problem {
	return fail(protocol.CodeRequestTimeout, "send it again", "the request body did not arrive in the time this server waits for one")
}

// decodeJSON reads a JSON body into v as every reader of the protocol reads
// one (protocol.UnmarshalRequest, PROTOCOL.md §3.3): one I-JSON object, names
// matched exactly, nested at most protocol.MaxDepth deep, and no member v
// does not name.
func decodeJSON(data []byte, v any) error {
	return decoded(protocol.UnmarshalRequest(data, v))
}

// decodeRecord is decodeJSON for a revocation record, the one body whose
// unknown members are ignored, as a client ignores them (protocol.Unmarshal,
// PROTOCOL.md §3.3, §11.15): a record made in advance may carry a statement
// this server does not know, and refusing it would refuse the revocation
// beside it. Each part that is known is still verified or refused, and nothing
// that is ignored is kept.
func decodeRecord(data []byte, v any) error {
	return decoded(protocol.Unmarshal(data, v))
}

func decoded(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, protocol.ErrNotBase64):
		return failErr(protocol.CodeInvalidRequest, "base64 of the exact file bytes", err)
	default:
		return failErr(protocol.CodeInvalidRequest, "", fmt.Errorf("the body is not the JSON object expected: %w", err))
	}
}

// required checks every named byte field is present.
func required(fields ...any) error {
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i+1].(protocol.Bytes) == nil {
			return fail(protocol.CodeInvalidRequest, "", "missing field %q", memberValue(fields[i].(string)))
		}
	}
	return nil
}

// detached is ctx apart from its request's end, for a store write a request
// makes once its work is done: the write runs to its end however its caller
// goes, so that what it changed is counted and reaches memory, and the store
// bounds each of its calls (bounded; dromas-dev/dromas-server#14).
func detached(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }

// mayHaveApplied reports whether a store write that returned err may have
// been applied all the same, so that a count reserved for it is kept, never
// given back (LIMITS.md rule 4; dromas-dev/dromas-server#14, #89, #90):
// what the store's one choke point for writes said, ErrUnknown, of anything
// but a refusal stated (Memory.write).
func mayHaveApplied(err error) bool { return errors.Is(err, ErrUnknown) }

// mailbox reads a mailbox's record; a mailbox that does not exist is nil, not an error.
func (s *Server) mailbox(ctx context.Context, a protocol.Address) (*Mailbox, error) {
	b, err := s.store.Mailbox(ctx, a)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return b, err
}

// lookup reads a mailbox's record for a call that has not shown that mailbox's pass.
// What memory holds is answered at once and is never refused or counted: a
// mailbox's record, or that a read found no such mailbox a moment ago. Anything else
// costs a read of the mailboxes table, and that read is what
// Limits.MissesPerMinute guards: the caller's address reserves a count before
// it, and keeps it only if the read finds no mailbox (s.miss). Lookups of one
// address made while its read is in flight share that read, and are counted
// for nothing: it costs no more for them (dromas-dev/dromas-server#6).
// One whose token (Store.Begin), taken once memory could not answer it, is
// later than the token the read began at reads again: that read may be from
// before a write this process applied before the lookup came, a revocation
// among them (#95). Each gets a copy of its own, since its caller may change
// the one it has.
func (s *Server) lookup(r *http.Request, a protocol.Address) (*Mailbox, error) {
	var since uint64
	for first := true; ; first = false {
		if b, ok := s.store.Known(a); ok {
			return b, nil
		}
		if first {
			since = s.store.Begin(a)
		}
		led := false
		v, err, _ := s.reads.Do(string(a[:]), func() (any, error) {
			led = true
			return s.lead(r, a)
		})
		var refused notRead
		switch {
		case errors.As(err, &refused) && !led:
			continue // its caller was refused before reading: try for ourselves
		case errors.As(err, &refused):
			return nil, refused.err
		case err != nil:
			return nil, err
		}
		read, _ := v.(sharedRead)
		if read.since < since {
			continue // a read begun before a write this lookup came after: read again
		}
		if read.b != nil {
			return cloneMailbox(read.b), nil
		}
		return nil, nil
	}
}

// sharedRead is what a lookup's shared read found of an address, and the
// token it began at.
type sharedRead struct {
	b     *Mailbox
	since uint64
}

// lead makes the read of a's record that lookups of a meanwhile share. It
// runs apart from its caller's request, bounded by storeTimeout, so a caller
// who hangs up fails none of them (dromas-dev/dromas-server#32), and it
// settles its reservation however it ends, a panic included (#36). A caller
// refused before reading makes no read, and those waiting on it ask for
// themselves (notRead). It takes its token before it reads, so every write
// this process applied before the token is in what it finds.
func (s *Server) lead(r *http.Request, a protocol.Address) (sharedRead, error) {
	m, err := s.miss(r)
	if err != nil {
		return sharedRead{}, notRead{err}
	}
	defer func() { m.release(s.now()) }() // settled below, but for a panic
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), storeTimeout)
	defer cancel()
	since := s.store.Begin(a)
	b, err := s.mailbox(ctx, a)
	if err == nil && b == nil {
		m.keep()
	} else {
		m.release(s.now())
	}
	return sharedRead{b: b, since: since}, err
}

// notRead is what a shared read gives when its caller was refused before
// reading: the caller's own refusal, for it alone.
type notRead struct{ err error }

func (n notRead) Error() string { return n.err.Error() }

// miss reserves a count of the caller's address under Limits.MissesPerMinute
// and Limits.RangeMissesPerMinute, before a read that a caller who named no
// mailbox makes the server do: a lookup's, or a send's second read of its
// sender, either of which may find no mailbox. It is kept if the read comes
// to nothing and released if not, so a caller is counted for what failed and
// never for what passed. A pass's signature checks reserve none: the flood
// budget the call spent at the gate bounds them (gate).
func (s *Server) miss(r *http.Request) (addressCount, error) {
	return s.misses.reserve(r.Context(), s.clientIP(r), s.now, " that named no mailbox or carried nothing that verified")
}

// spendRequest spends one of the flood budget of the caller's address
// (Limits.RequestBurst, Limits.RangeRequestBurst): every call that carries
// no pass this process has checked (gate), and every request no route
// matches (unrouted), as Let's Encrypt limits every endpoint per address
// (dromas-dev/dromas-server#58). It is sized far above what an honest
// crowd behind one address makes, the site's pages included: for floods
// alone. A refusal is the problem to answer with.
func (s *Server) spendRequest(r *http.Request) *problem {
	return s.requests.take(r.Context(), s.clientIP(r), s.now, " with no pass this server has checked")
}

// spendRegistration spends a registration of the caller's address
// (reserveRegistration), kept at once.
func (s *Server) spendRegistration(r *http.Request, why string) error {
	if p := s.regs.take(r.Context(), s.clientIP(r), s.now, why); p != nil {
		return p
	}
	return nil
}

// reserveRegistration reserves a registration of the caller's address: of
// its IPv4 address or IPv6 /64, and of its IPv6 /48, as Let's Encrypt counts
// new accounts (dromas-dev/dromas-server#57), before the work they guard, to
// be kept or given back once its outcome is known (addressLimit.reserve). why
// is said after the refusal's words.
func (s *Server) reserveRegistration(r *http.Request, why string) (addressCount, error) {
	return s.regs.reserve(r.Context(), s.clientIP(r), s.now, why)
}

// perDay is one of a mailbox's numbers a day: its buckets, the number, and the
// words of a refusal, with a %d for the number.
type perDay struct {
	bs    *buckets
	n     int
	words string
}

// refusal is the answer to a call past d, waiting wait.
func (d perDay) refusal(wait time.Duration) *problem {
	return rateLimited(protocol.Quota(d.bs.name), wait, d.words, quotaValue(d.n))
}

// The mailbox's numbers a day, as a refusal names them.
func (s *Server) sendsADay(n int) perDay {
	return perDay{s.sends, n, "this mailbox has sent as many messages as %d a day allows"}
}

func (s *Server) renewalsADay() perDay {
	return perDay{s.renewals, s.limits().RenewalsPerDay, "this mailbox has renewed its prekey as often as %d a day allows"}
}

func (s *Server) certificatesADay() perDay {
	return perDay{s.certs, s.limits().CertificatesPerDay, "this mailbox's identity has certified as many new working keys as %d a day allows"}
}

func (s *Server) raisesADay() perDay {
	return perDay{s.raises, s.limits().CertificateRevocationsPerDay, "this mailbox's identity has raised its revocation of certificates as often as %d a day allows"}
}

// longest is p, the refusal of one of mailbox a's counts, or the refusal of one
// of also, the mailbox's other counts in memory that the same call would spend,
// read without taking from them: whichever waits longest, under its own name.
// RFC 8555 §6.6 asks that Retry-After be when every limit lets the same
// request through (dromas-dev/dromas-server#56). Counts behind work, a
// read of storage or a signature check, are not read ahead of it: the order
// of checks puts them last because they cost.
func (s *Server) longest(p *problem, a protocol.Address, also ...perDay) *problem {
	now := s.now()
	for _, d := range also {
		if ok, wait := d.bs.ready(a.String(), now); !ok && wait > p.retryAfter {
			p = d.refusal(wait)
		}
	}
	return p
}

// spendCall spends one of mailbox a's calls (Limits.CallBurst), the budget of
// every call with its pass that no other budget counts. An account that lifts
// it comes with lim.CallBurst zero. also are the mailbox's other counts the same
// call would spend, which a refusal reads (longest).
func (s *Server) spendCall(a protocol.Address, lim Limits, also ...perDay) error {
	if lim.CallBurst == 0 {
		return nil
	}
	if ok, wait := s.calls.take(a.String(), s.now()); !ok {
		return s.longest(rateLimited(protocol.QuotaCalls, wait, "this mailbox has made as many calls as it may for now"), a, also...)
	}
	return nil
}

// limitsOf returns the limits of mailbox a, which showed its pass: the server's
// for a mailbox this process holds that is in no account, read from nothing;
// otherwise with whatever its account lifts.
func (s *Server) limitsOf(ctx context.Context, a protocol.Address) (Limits, error) {
	if st, ok := s.store.Held(a); ok && !st.InAccount {
		return s.limits(), nil
	}
	b, ok := s.store.Known(a)
	if !ok || b == nil {
		var err error
		if b, err = s.mailbox(ctx, a); err != nil || b == nil {
			return s.limits(), err
		}
	}
	return s.limitsFor(ctx, b)
}

// spendOwner spends a call by mailbox a, which showed its pass, from its budget,
// with whatever its account lifts. also are as spendCall's.
func (s *Server) spendOwner(ctx context.Context, a protocol.Address, also ...perDay) error {
	lim, err := s.limitsOf(ctx, a)
	if err != nil {
		return err
	}
	return s.spendCall(a, lim, also...)
}

var noSuchMailbox = fail(protocol.CodeMailboxNotFound, "check the address", "no mailbox has this address")

func revoked() *problem {
	return fail(protocol.CodeMailboxRevoked, "the mailbox you named is revoked, forever: ask its owner for their new address", "this mailbox is revoked")
}

// revokedWith is revoked carrying the record b holds of the revoked
// address, its identity with what the identity revoked: every 410 mailbox_revoked
// answered from what is held of an address carries it, so a client checks
// it with no second call (PROTOCOL.md §11.3; dromas-dev/dromas-client#353).
func revokedWith(b *Mailbox) *problem {
	p := revoked()
	p.record = b.record()
	return p
}

// rateLimited is a 429 for a call past limit q, which it names with whom q
// counted the call against (PROTOCOL.md §11.5), and how long to wait in
// Retry-After.
func rateLimited(q protocol.Quota, wait time.Duration, format string, values ...value) *problem {
	p := spent(protocol.CodeRateLimited, wait, format, values...)
	p.quota = q
	return p
}

// day is the period of a number a day.
const day = 24 * time.Hour

// spent is a 429 of code, with how long to wait in Retry-After: a limit with
// a code of its own (a paced drain).
func spent(code protocol.Code, wait time.Duration, format string, values ...value) *problem {
	p := fail(code, "wait for Retry-After, then retry", format, values...)
	p.retryAfter = wait
	return p
}

// retrySeconds is a wait in whole seconds, rounded up, as Retry-After gives it.
func retrySeconds(wait time.Duration) int { return int((wait + time.Second - 1) / time.Second) }

// hex64 matches a message id in a path: 64 lowercase hex characters.
var hex64 = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

func pathID(r *http.Request) ([32]byte, error) {
	var id [32]byte
	s := r.PathValue("id")
	if !hex64.MatchString(s) {
		return id, fail(protocol.CodeMessageNotFound, "treat it as gone", "no message has this id")
	}
	_, err := hex.Decode(id[:], []byte(s))
	return id, err
}

// nameRun is a run of 64 or more letters, digits, "-" and "_": every address
// ("d_" and 64 of base64url, whose "-" and "_" fall anywhere in it) and message
// id (64 hex), wherever a log line holds one.
var nameRun = regexp.MustCompile(`[0-9A-Za-z_-]{64,}`)

// redact replaces each run of 64 or more letters, digits, "-" and "_" in a log
// line with the name logNames gives it: no log line carries an address or a
// message id, in a path, a store's error or anywhere else
// (dromas-dev/dromas-server#9).
func redact(line []byte) []byte {
	k := logNames.current()
	return nameRun.ReplaceAllFunc(line, func(run []byte) []byte { return []byte(k.name(run)) })
}

// logName is the name a log gives a value it never writes, under the key
// logNames holds now: the name redact gives a run.
func logName(v []byte) string { return logNames.current().name(v) }

// logNames is the key every log of this process names values under.
var logNames = &logNamer{now: time.Now}

// logKeyLife is how long one key names values: a name matches its value only
// within it, and once the key is gone nobody can match it, the operator
// included (PROTOCOL.md §13; dromas-dev/dromas-server#203).
const logKeyLife = 24 * time.Hour

// logNamer holds the key a log names values under: made at random when it is
// first used, replaced once it has named values for logKeyLife, and never
// written anywhere. A line reads it with one atomic load.
type logNamer struct {
	now func() time.Time
	key atomic.Pointer[logKey]
}

// logKey is one SipHash-2-4 key, and the time it is replaced.
type logKey struct {
	k0, k1 uint64
	until  time.Time
}

// current is the key in force, a new one made at random once the last has
// run its life.
func (n *logNamer) current() *logKey {
	old := n.key.Load()
	now := n.now()
	if old != nil && now.Before(old.until) {
		return old
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	k := &logKey{k0: binary.LittleEndian.Uint64(b[:8]), k1: binary.LittleEndian.Uint64(b[8:]), until: now.Add(logKeyLife)}
	if n.key.CompareAndSwap(old, k) {
		return k
	}
	return n.key.Load()
}

// name is "#" and the 16 hex characters of the SipHash-2-4 under k of v in
// lower case, a keyed PRF as Linux names a pointer in its logs (siphash_1u64
// under a random ptr_key, lib/vsprintf.c): only this process can compute it,
// and only while k is in force.
func (k *logKey) name(v []byte) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], siphash.Hash(k.k0, k.k1, []byte(protocol.LowerASCII(string(v)))))
	return "#" + hex.EncodeToString(b[:])
}

// redactor is a log's writer that redacts each line written to it: a
// log.Logger writes each line whole, in one call.
type redactor struct{ w io.Writer }

func (r redactor) Write(p []byte) (int, error) {
	if _, err := r.w.Write(redact(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Redacting is w, redacting each line written to it (redact): the writer
// under every log dromas-server keeps, net/http's own among them.
func Redacting(w io.Writer) io.Writer {
	if _, ok := w.(redactor); ok {
		return w
	}
	return redactor{w}
}

// AWSLogger is the logger for the AWS SDK's own lines, written to w through
// Redacting: its default writes to stderr apart from the redaction
// (dromas-dev/dromas-server#72).
func AWSLogger(w io.Writer) logging.Logger { return logging.NewStandardLogger(Redacting(w)) }

// redacting is l writing through Redacting, so that every line logged
// through a Config's Log is redacted whoever made it; nil if l is.
func redacting(l *log.Logger) *log.Logger {
	if l == nil {
		return nil
	}
	if _, ok := l.Writer().(redactor); ok {
		return l
	}
	return log.New(redactor{l.Writer()}, l.Prefix(), l.Flags())
}

// loggedMethod is what the access log writes of a request's method: one of
// the form methodName reads and no longer than longestMethod, or its length
// alone, so a caller makes no line longer (dromas-dev/dromas-server#11).
// A token may hold digits and "-._!~|#", and redact finds only an unbroken
// run of letters, digits, "-" and "_", so a method written as it came could
// carry an address split by one character, or a name that reads as one redact
// gives (#79); and capitals and "-" are of that run, so a method of 64 of them
// would be written as such a name (dromas-dev/dromas-client#413 item 1).
func loggedMethod(m string) string {
	if len(m) > longestMethod || !methodName.MatchString(m) {
		return fmt.Sprintf("(a method of %d bytes)", len(m))
	}
	return m
}

// methodName is the form of every method the IANA HTTP Method Registry
// lists (read 2026-10-24), "*", which it reserves, aside: capitals and
// hyphens.
var methodName = regexp.MustCompile(`\A[A-Z][A-Z-]*\z`)

// longestMethod is the length of the longest method that registry lists,
// UPDATEREDIRECTREF: no method written as it came is long enough to hold a
// run redact reads, so none is written as a name redact gives.
const longestMethod = len("UPDATEREDIRECTREF")

// loggedPath is what the access log writes of a request's path, built from
// what the routers matched and never from the path as sent or decoded: the
// pattern of the route that answered it, each wildcard's value written as
// logName names it, whatever the value holds, so no byte the caller sent is
// written and an escaped character cannot split an address past the
// redaction (dromas-dev/dromas-server#62, #11); a site's page as the
// site's pattern and the path's length; and a path no route answered by its
// length alone.
func loggedPath(r *http.Request) string {
	sent, _, _ := strings.Cut(r.RequestURI, "?")
	_, pattern, ok := strings.Cut(r.Pattern, " ")
	if !ok {
		pattern = r.Pattern
	}
	switch {
	case pattern == "":
		return fmt.Sprintf("(a path of %d bytes)", len(sent))
	case !strings.Contains(pattern, "{"):
		return fmt.Sprintf("%s (a path of %d bytes)", pattern, len(sent))
	}
	k := logNames.current()
	return wildcard.ReplaceAllStringFunc(pattern, func(w string) string {
		if w == "{$}" { // the end of the path, no wildcard's value
			return ""
		}
		return k.name([]byte(r.PathValue(strings.TrimSuffix(strings.Trim(w, "{}"), "..."))))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	code   protocol.Code // the problem's, when the answer is one (noteCode)
	gone   bool          // its caller went away, and nothing is sent (noteGone)
}

// statusGone records a request whose caller went away before its answer,
// which is not sent: nginx's code for it, NGX_HTTP_CLIENT_CLOSED_REQUEST
// in ngx_http_request.h, which it logs and never sends. No answer of this
// server's is 499.
const statusGone = 499

// noteGone tells the statusWriter beneath w, if there is one, that the
// request's caller went away and nothing is sent: it is recorded as
// statusGone.
func noteGone(w http.ResponseWriter) {
	for {
		switch x := w.(type) {
		case *statusWriter:
			x.status, x.code, x.gone = statusGone, "", true
			return
		case interface{ Unwrap() http.ResponseWriter }:
			w = x.Unwrap()
		default:
			return
		}
	}
}

// noteCode tells the statusWriter beneath w, if there is one, that the answer
// is a problem of code c.
func noteCode(w http.ResponseWriter, c protocol.Code) {
	for {
		switch x := w.(type) {
		case *statusWriter:
			x.code = c
			return
		case interface{ Unwrap() http.ResponseWriter }:
			w = x.Unwrap()
		default:
			return
		}
	}
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the connection through the log.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// observed logs each request (method, path, status and duration, as
// loggedMethod, loggedPath and redact write them; never a pass, never a
// body) and counts it by route,
// status and code (Metrics). The route is the pattern the routers matched,
// which each sets on the request as it routes it: never the path as sent.
// A request whose caller went away, which ends with nothing sent
// (http.ErrAbortHandler), is recorded as statusGone (noteGone); a handler's
// other panic is net/http's to log, and is not recorded here.
func (s *Server) observed(h http.Handler) http.Handler {
	if s.log == nil && s.metrics == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		returned := false
		defer func() {
			if !returned && !sw.gone {
				return
			}
			took := time.Since(start)
			if s.log != nil {
				s.log.Printf("%s %s %d %s", loggedMethod(r.Method), loggedPath(r), sw.status, took.Round(time.Microsecond))
			}
			s.metrics.answered(r.Pattern, sw.status, sw.code, took)
		}()
		h.ServeHTTP(sw, r)
		returned = true
	})
}

func formatTime(t time.Time) string { return t.UTC().Format(protocol.TimeLayout) }

func hexID(id [32]byte) string { return hex.EncodeToString(id[:]) }
