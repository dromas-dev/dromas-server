package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// A mailbox proves itself with a pass it signs for itself (PROTOCOL.md §8),
// by its identity, which is always taken, or by a working key under exactly
// the certificate of its current statement, or, at a registration or a
// renewal, of the statement the call brings. The pass names its signer by its
// rank, and the server finds the key by that rank alone: the identity's at 0,
// and otherwise the working key of the certificate it keeps. The server issues
// nothing and stores nothing for it. A pass is checked in three steps,
// cheapest first (PROTOCOL.md §5.4): the rank it names against the signers
// the call takes, which costs no signature check; that signer against the
// identity on record, for a certificate the identity's signature on it with
// every rule of a certificate, as when it was put on record; and the
// signature on the pass. So a pass by the identity costs one signature check,
// and one under a certificate two, whether it verifies or not. A pass that
// passed is remembered until it runs out, and every later call that carries
// it is a lookup in memory.

// seenPass is a pass this process checked: the hash of its Authorization
// value as protocol.Pass.Authorization writes it, the pass's key in memory,
// and as it was shown, which the gate knows it by; the signer it is signed
// by; and until when it is taken: the moment it runs out or its signer's
// certificate ends, whichever comes first.
type seenPass struct {
	sum    [32]byte
	raw    [32]byte
	signer [32]byte
	until  time.Time
}

// passes remembers, for each mailbox, the pass it showed last, and each such
// pass's two hashes with its mailbox, for the gate, which knows the pass only by
// its hash (known). An entry goes when its pass has run out, which is at
// most protocol.MaxPassLifetime after it was checked, so the maps hold only
// mailboxes that called within that time.
type passes struct {
	mu    sync.Mutex
	seen  map[protocol.Address]seenPass
	sums  map[[32]byte]knownPass // each seenPass's sum and raw
	sweep time.Time              // when prune next runs
}

// knownPass is whose a checked pass is, and until when it is taken.
type knownPass struct {
	mailbox protocol.Address
	until   time.Time
}

func newPasses() *passes {
	return &passes{seen: map[protocol.Address]seenPass{}, sums: map[[32]byte]knownPass{}}
}

// has reports whether the Authorization value hashing to sum is the pass mailbox
// a showed last, in either form, checked as signed by the signer whose hash is
// signer and not run out at now.
func (ps *passes) has(a protocol.Address, sum, signer [32]byte, now time.Time) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p, ok := ps.seen[a]
	return ok && (p.sum == sum || p.raw == sum) && p.signer == signer && now.Before(p.until)
}

// known returns the mailbox whose pass the Authorization value hashing to sum
// is, in either form, if it is the pass that mailbox showed last and it has not
// run out at now.
func (ps *passes) known(sum [32]byte, now time.Time) (protocol.Address, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	k, ok := ps.sums[sum]
	if !ok || !now.Before(k.until) {
		return protocol.Address{}, false
	}
	return k.mailbox, true
}

// keep remembers a pass of mailbox a that was checked at now, in place of the
// one it showed before.
func (ps *passes) keep(a protocol.Address, p seenPass, now time.Time) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if !now.Before(ps.sweep) {
		for k, v := range ps.seen {
			if !now.Before(v.until) {
				ps.forget(k, v)
			}
		}
		ps.sweep = now.Add(protocol.MaxPassLifetime)
	}
	if old, ok := ps.seen[a]; ok {
		ps.forget(a, old)
	}
	ps.seen[a] = p
	ps.sums[p.sum], ps.sums[p.raw] = knownPass{a, p.until}, knownPass{a, p.until}
}

// forget drops mailbox a's pass p. The caller holds mu.
func (ps *passes) forget(a protocol.Address, p seenPass) {
	delete(ps.seen, a)
	delete(ps.sums, p.sum)
	delete(ps.sums, p.raw)
}

// standingOf returns what checking mailbox a's pass needs: from memory when this
// process holds the mailbox, so that a poll never leaves it, and otherwise from
// what is held of the address (lookup), which it returns as b. ok is false
// for an address with no mailbox.
func (s *Server) standingOf(r *http.Request, a protocol.Address) (st Standing, b *Mailbox, ok bool, err error) {
	if st, ok := s.store.Held(a); ok {
		return st, nil, true, nil
	}
	if b, err = s.lookup(r, a); err != nil || b == nil {
		return Standing{}, nil, false, err
	}
	st, ok, err = b.standing()
	return st, b, ok, err
}

// revokedAt is revoked for a call about revoked address a, which carries
// the record where it is at hand: in b, what standingOf read, or in memory
// (Known). A standing in memory alone holds no record, and a call that has
// shown no pass is never made to read one, so that a poll never leaves the
// process: then the answer carries none, and its client reads the mailbox
// (PROTOCOL.md §12.5).
func (s *Server) revokedAt(a protocol.Address, b *Mailbox) *problem {
	if b == nil {
		b, _ = s.store.Known(a)
	}
	if b == nil || b.State != Revoked {
		return revoked()
	}
	return revokedWith(b)
}

// serverName is the name the caller called this server by, if it is one of
// the server's own: the request's Host written as a server name
// (protocol.ServerName, PROTOCOL.md §8), which a Host can still carry port 80
// or 443 ahead of, so that checking a pass never rests on which scheme a
// request came by: a server may learn that only from a forwarded header, and
// an authentication check does not hang on one. A pass names the server it was
// made for, and the name is not sent with it: checked against a name that is
// not ours, a pass made for another server would pass here.
func (s *Server) serverName(r *http.Request) (string, bool) {
	name := protocol.ServerName(r.Host)
	return name, len(s.names) == 0 || slices.Contains(s.names, name)
}

// authorization returns the call's Authorization value, "" when it has none.
// one is false for a call with two lines or more: which of them is the
// pass is not for the server to choose, so such a call carries no pass and
// is refused as one that is not a pass is.
func authorization(r *http.Request) (auth string, one bool) {
	switch v := r.Header.Values("Authorization"); len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	}
	return "", false
}

func invalidPass(hint, detail string) *problem {
	return fail(protocol.CodeInvalidPass, hint, detail)
}

// listedCertificate refuses a pass of a mailbox whose current certificate its
// identity's revocation of certificates covers (PROTOCOL.md §10.2, §11.4 rule
// 1): no pass under that certificate is taken, nor one under any other but
// the next statement's, and only the identity's pass is, until the mailbox
// publishes a prekey under a certificate above it, which needs no pass under
// the old one.
func listedCertificate() *problem {
	return fail(protocol.CodeCertificateRevoked, "publish a new prekey under a new certificate: dromas prekey renew where the identity can sign, or dromas cert request for the identity's holder to certify", "the mailbox's current certificate is one its identity's revocation of certificates covers")
}

// The hints of a 401: what a client does about it.
const (
	hintPass    = "send the mailbox's pass in Authorization, signed by its identity or the signer of its current prekey (dromas and dr_owner do this)" //nolint:gosec // a hint's words, not a credential
	hintNewPass = "sign a new pass and retry once (dromas and dr_owner do this)"                                                                       //nolint:gosec // a hint's words, not a credential
)

// takes is whom a call takes a pass by (PROTOCOL.md §8): the mailbox's
// identity, by its document, which is always taken, and the signer beside it,
// of rank rank and hash signer (Mailbox.Signer), with its certificate and the
// identity's signature over it where the signer is a working key: the
// mailbox's current signer, or at a registration or a renewal the signer of
// the statement the call brings. listed is true where the revocation of
// certificates held covers that signer, and then only the identity's pass is
// taken.
type takes struct {
	identity      string
	rank          uint64
	signer        [32]byte
	cert, certSig string
	listed        bool
}

// takesOf is whom a call about the mailbox of standing st takes a pass by:
// its identity, and its current signer.
func takesOf(st Standing) takes {
	return takes{identity: st.Identity, rank: st.Rank, signer: st.Signer, cert: st.Cert, certSig: st.CertSig, listed: st.Listed}
}

// takesRecord is takesOf for a mailbox's record, b.
func takesRecord(b *Mailbox) takes {
	return takes{identity: string(b.Identity), rank: b.Rank, signer: b.Signer, cert: string(b.Certificate), certSig: string(b.CertificateSig)}
}

// takesStatement is whom a registration or a renewal of the mailbox whose
// identity document is doc takes a pass by: the identity, and the signer of
// the statement it brings, whose certificate, where it has one, it brings
// too.
func takesStatement(doc []byte, signer *protocol.Signer, cert, certSig []byte) takes {
	return takes{identity: string(doc), rank: signer.Rank(), signer: signerHash(signer), cert: string(cert), certSig: string(certSig)}
}

// checkPass checks that the call carries the pass of mailbox a: made for this
// server, not run out, and signed by one that t takes (PROTOCOL.md §8): the
// identity, at rank 0, always; and a working key under t's certificate, at
// its serial, unless the revocation of certificates held covers it. p is the
// call's pass if the caller parsed it already, and otherwise nil.
//
// A pass of another rank is certificate_revoked where t.listed, and
// otherwise certificate_superseded, naming the certificate's serial where
// t's signer is one.
//
// A pass this process does not remember costs signature checks, and anyone
// can bring one: the flood budget its call spent at the gate, before the
// pass is checked, bounds them (gate). One the process remembers is a
// lookup in memory.
func (s *Server) checkPass(r *http.Request, a protocol.Address, t takes, p *protocol.Pass) error {
	_, err := s.passCheck(r, a, t, p, true)
	return err
}

// checkPassBy is checkPass, and the pass it took: by the identity, or by t's
// signer, which the call's reads and writes are then held to (passBy).
func (s *Server) checkPassBy(r *http.Request, a protocol.Address, t takes, p *protocol.Pass) (passBy, error) {
	return s.passCheck(r, a, t, p, true)
}

// checkPassBounded is checkPass for a call that a count taken before it
// already bounds, a registration's (Limits.RegistrationsPerHour): its pass
// is checked without a count of its own.
func (s *Server) checkPassBounded(r *http.Request, a protocol.Address, t takes) error {
	_, err := s.passCheck(r, a, t, nil, false)
	return err
}

func (s *Server) passCheck(r *http.Request, a protocol.Address, t takes, p *protocol.Pass, count bool) (_ passBy, err error) {
	auth, one := authorization(r)
	if !one || len(auth) > protocol.MaxPassAuthorization {
		if !count {
			return passBy{}, invalidPass(hintPass, "no pass, or not a pass")
		}
		return passBy{}, s.notAPass(r) // two lines, or longer than any pass can be: refused before it is hashed or parsed
	}
	now := s.now()
	sum := sha256.Sum256([]byte(auth))
	var identity [32]byte // the identity's signer hash: zero (signerHash)
	took := func(by [32]byte) passBy { return passBy{addr: a, identity: by == identity, signer: by} }
	remembered := func(sum [32]byte) (passBy, bool) {
		switch {
		case s.passes.has(a, sum, identity, now):
			return took(identity), true
		case !t.listed && t.rank != 0 && s.passes.has(a, sum, t.signer, now):
			return took(t.signer), true
		}
		return passBy{}, false
	}
	if by, ok := remembered(sum); ok {
		s.metrics.pass(true, nil)
		return by, nil
	}
	if p == nil {
		var err error
		if p, err = protocol.ParsePass(auth); err != nil {
			err = invalidPass(hintPass, "no pass, or not a pass")
			if count {
				err = s.notAPass(r)
			}
			s.metrics.pass(false, err)
			return passBy{}, err
		}
	}
	// A pass is remembered by protocol.Pass.Authorization, which writes it in
	// the one form a client does: so the same pass in another header a server
	// reads (PROTOCOL.md §8) is answered from memory too, for one check.
	raw := sum
	if one := sha256.Sum256([]byte(p.Authorization())); one != sum {
		if by, ok := remembered(one); ok {
			s.metrics.pass(true, nil)
			return by, nil
		}
		sum = one
	}
	defer func() { s.metrics.pass(false, err) }()
	// Where the signer is revoked, every pass but the identity's is answered so
	// before any count, date or signature (PROTOCOL.md §8, §11.4 rule 1): the
	// mailbox learns its state whichever other pass it carries. A pass of rank
	// 0, the identity's, goes on, and is judged as any pass is.
	if t.listed && (p.Address != a || p.Rank != 0) {
		return passBy{}, listedCertificate()
	}
	if p.Address != a {
		return passBy{}, invalidPass(hintPass, "the pass is another mailbox's")
	}
	name, ours := s.serverName(r)
	if !ours {
		return passBy{}, invalidPass("call the server by the name in its URL", "this server does not take a pass made for the name this request names")
	}
	// Run out, or running out too far ahead: either way the mailbox signs another.
	// A new pass cures neither if the caller's clock is off, so each says
	// what this clock reads and which way the caller's is likely wrong.
	if !now.Before(p.NotAfter) {
		return passBy{}, fail(protocol.CodePassExpired, fmt.Sprintf("%s; refused again, this machine's clock reads %d minutes or more behind the server's: check it", hintNewPass, protocol.PassLifetime/time.Minute),
			"the pass has run out")
	}
	if p.NotAfter.After(now.Add(protocol.MaxPassLifetime)) {
		return passBy{}, fail(protocol.CodePassExpired, fmt.Sprintf("%s; refused again, this machine's clock reads more than %d minutes ahead of the server's: check it", hintNewPass, protocol.PassSkew/time.Minute),
			fmt.Sprintf("the pass runs out more than %d minutes from now", protocol.MaxPassLifetime/time.Minute))
	}
	// 1. The signer the pass names, by its rank, against the two the call
	// takes: what refuses a pass of another signer with no signature checked.
	if p.Rank != 0 && (t.rank == 0 || p.Rank != t.rank) {
		return passBy{}, otherSigner(t.rank)
	}
	// 2. That signer against the identity on record, as when it was put on
	// record (PROTOCOL.md §5.4 step 3): a certificate by the identity's
	// signature and every rule of a certificate, its dates last; the identity
	// by its document. A certificate that does not verify is a record that
	// is wrong, which a new prekey, checked in full, puts right.
	id, err := protocol.ParseIdentity([]byte(t.identity))
	if err != nil {
		return passBy{}, s.wrongRecord(a, t.rank, err)
	}
	by := identity
	var cert *protocol.Certificate
	if p.Rank != 0 {
		cert, err = protocol.CheckCertificate(id, []byte(t.cert), []byte(t.certSig), now)
		switch {
		case errors.Is(err, protocol.ErrCertificateNotBegun):
			return passBy{}, fail(protocol.CodePassExpired, "a certificate starts an hour before it is made: check this machine's clock, then dromas prekey renew", "the certificate the pass is signed under has not begun")
		case errors.Is(err, protocol.ErrCertificateTime):
			return passBy{}, fail(protocol.CodePassExpired, "publish a new prekey, which comes with a new certificate: dromas prekey renew where the identity can sign, or dromas cert request for the identity's holder to certify", "the certificate the pass is signed under has ended")
		case err != nil:
			return passBy{}, s.wrongRecord(a, t.rank, err)
		}
		by = t.signer
	}
	// 3. The signature, under that signer's key (protocol.Pass.Verify).
	if _, err := p.Verify(id, cert, name, now); err != nil {
		return passBy{}, invalidPass(hintNewPass, "the pass is not this mailbox's for this server")
	}
	// A pass is never good for longer than the certificate it is under.
	until := p.NotAfter
	if cert != nil && cert.NotAfter().Before(until) {
		until = cert.NotAfter()
	}
	s.passes.keep(a, seenPass{sum: sum, raw: raw, signer: by, until: until}, now)
	return took(by), nil
}

// otherSigner refuses a pass signed by neither the identity nor the signer
// the call takes a pass by, of rank rank: certificate_superseded, naming no
// certificate where the signer is the identity. No signature was checked.
func otherSigner(rank uint64) error {
	if rank == 0 {
		return fail(protocol.CodeCertificateSuperseded, "sign the pass with the mailbox's identity, the signer of its current prekey: dromas does", "the pass is not signed by the mailbox's identity, which signs its current prekey")
	}
	return fail(protocol.CodeCertificateSuperseded, "sign the pass with the identity, or the working key of the mailbox's newest prekey: dromas does", "the pass is signed by neither the identity nor certificate %d, the one this call takes a pass under", certificateSerialValue(rank))
}

// wrongRecord is the answer to a pass whose signer on record, of rank rank,
// does not verify against the identity on record of mailbox a, which err
// says, and logs it: the record is wrong.
func (s *Server) wrongRecord(a protocol.Address, rank uint64, err error) *problem {
	if s.log != nil {
		s.log.Printf("mailbox %s: the signer on record does not verify against the identity on record: %v", a, err) // the address redacted, as every line is
	}
	const hint = "publish a new prekey: dromas prekey renew"
	if rank == 0 {
		return fail(protocol.CodeCertificateSuperseded, hint, "the mailbox's identity on record is not an identity document")
	}
	return fail(protocol.CodeCertificateSuperseded, hint, "the mailbox's certificate on record, %d, does not verify against its identity", certificateSerialValue(rank))
}

// notAPass refuses a call whose Authorization holds no pass, and counts it
// against the caller's address as a check that failed.
func (s *Server) notAPass(r *http.Request) error {
	if err := s.failed(r); err != nil {
		return err
	}
	return invalidPass(hintPass, "no pass, or not a pass")
}

// failed counts a check that failed against the caller's address, for one
// refused before a reservation was taken (s.miss). Past the count it is
// refused as such instead.
func (s *Server) failed(r *http.Request) error {
	m, err := s.miss(r)
	if err != nil {
		return err
	}
	m.keep()
	return nil
}

// owner authenticates a call a mailbox makes about itself: it returns the
// address in the path, once the call has shown that mailbox's pass, and the
// request's context carrying the pass it took, which the call's reads and
// writes of the store are held to (withPass). A mailbox this process holds is
// checked from memory; any other costs a read of its record, which lookup
// limits for an address that names no mailbox. params are the query
// parameters the call takes (pathAddr).
func (s *Server) owner(r *http.Request, params ...string) (protocol.Address, context.Context, error) {
	a, err := pathAddr(r, params...)
	if err != nil {
		return a, nil, s.refusedForm(r, err)
	}
	st, b, ok, err := s.standingOf(r, a)
	var p *protocol.Pass
	switch {
	case err != nil:
		return a, nil, err
	case st.State == Revoked:
		return a, nil, s.revokedAt(a, b)
	case !ok, st.State != Active: // no mailbox, or none in the state that takes calls
		return a, nil, noSuchMailbox
	case st.Listed:
		// Its current certificate is revoked: the state is answered before the
		// pass, and only a pass that parses goes on, for the identity's alone
		// to be taken (PROTOCOL.md §11.4 rule 1, §8).
		auth, one := authorization(r)
		if p, err = protocol.ParsePass(auth); !one || err != nil {
			return a, nil, listedCertificate()
		}
	}
	by, err := s.checkPassBy(r, a, takesOf(st), p)
	if err != nil {
		return a, nil, err
	}
	return a, withPass(r.Context(), by), nil
}

// sender authenticates a send: the sender is the mailbox the call's pass names
// (PROTOCOL.md §11.10, step 1).
// It returns the pass it took too, which the send's write is held to
// (sendHeld), and the sender's record where it read that record again
// (reread), which the send then holds the sender to.
func (s *Server) sender(r *http.Request) (passBy, *Mailbox, error) {
	auth, one := authorization(r)
	p, err := protocol.ParsePass(auth)
	if !one || err != nil {
		return passBy{}, nil, s.notAPass(r)
	}
	a := p.Address
	st, b, ok, err := s.standingOf(r, a)
	var again *Mailbox
	if err == nil && ok && b != nil && st.State == Active && !carries(p, st) {
		again, st, ok, err = s.reread(r, a, p)
	}
	switch {
	case err != nil:
		return passBy{addr: a}, nil, err
	case st.State == Revoked:
		return passBy{addr: a}, nil, fail(protocol.CodeSenderRevoked, "your mailbox is revoked: make a new one, dromas init", "the sending mailbox is revoked")
	case !ok, st.State != Active:
		return passBy{addr: a}, nil, fail(protocol.CodeSenderNotRegistered, "register your own mailbox first: dromas init", "the mailbox the pass names is not registered")
	}
	by, err := s.checkPassBy(r, a, takesOf(st), p)
	if err != nil {
		return passBy{addr: a}, nil, err
	}
	return by, again, nil
}

// carries reports whether pass p names st's signer or its identity by its
// rank, the only two it can be taken by (checkPass). It checks no signature.
func carries(p *protocol.Pass, st Standing) bool {
	return p.Rank == 0 || p.Rank == st.Rank
}

// reread reads sender a's record again, whatever memory holds, for a pass
// that names neither signer of the record memory holds, which this process
// has not loaded (standingOf). Under routing by address, a sender's renewal
// reaches the other processes by the feed, and its first send under the new
// certificate can come first (ARCHITECTURE.md § The in-process plan, rule 4).
// Anyone can bring such a pass, so the read is counted under
// Limits.MissesPerMinute (s.miss): kept unless what it reads takes the
// pass's rank, and given back where the store fails. As a lookup's read
// (lead), it runs apart from its caller's request, so a caller that hangs up
// keeps the miss.
// It returns the record it read and its standing, which the pass is then
// judged against.
func (s *Server) reread(r *http.Request, a protocol.Address, p *protocol.Pass) (*Mailbox, Standing, bool, error) {
	m, err := s.miss(r)
	if err != nil {
		return nil, Standing{}, false, err
	}
	ctx, cancel := bounded(context.WithoutCancel(r.Context()))
	defer cancel()
	b, err := s.store.Reread(ctx, a)
	switch {
	case errors.Is(err, ErrNotFound):
		m.keep()
		return nil, Standing{}, false, nil
	case err != nil:
		m.release(s.now())
		return nil, Standing{}, false, err
	}
	st, ok, err := b.standing()
	if err == nil && ok && st.State == Active && carries(p, st) {
		m.release(s.now())
	} else {
		m.keep()
	}
	return b, st, ok, err
}
