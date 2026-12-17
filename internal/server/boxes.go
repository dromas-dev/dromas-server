package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// registerLimit bounds a registration or prekey body: its largest, a
// registration under a certificate, is about 21 KB in base64 (an identity
// document of 2,633 bytes, a statement and a certificate statement of a few
// hundred and 3,640, and two signatures of protocol.SignatureSize), so this is
// generous.
const registerLimit = 64 << 10

// hintDocument is what to do about an identity document the server does not
// take as one.
const hintDocument = "the identity document is \"" + protocol.IdentityTag + "\", LF, then the DER SubjectPublicKeyInfo of an ML-DSA-87 key, and nothing after: dromas init writes it"

// register is PUT /v1/<address> (PROTOCOL.md §11.7). It is a call of a mailbox that
// does not exist yet, so its address pays for it: its body is read only once
// the call has spent one of its address's flood budget at the gate, as a
// revocation's is.
//
// Registration never changes a mailbox, so what is kept of the address is read
// before any signature, and a mailbox registered there, or an address revoked,
// is answered from it, held in memory or read, by one path (registered),
// spending none of the address's registrations (PROTOCOL.md §11.5, a request
// that would change nothing; dromas-dev/dromas-client#410), but for one that found nothing
// at its read and meets a mailbox at its write (ErrExists), one an identical
// registration made meanwhile among them: it kept its counts before its
// signatures, and is answered as registered (registered's bounded). An
// identical one, answered 200, then gives its counts back (refund), as
// Boulder's NewAccount refunds the loser of the same race. Memory answers with
// nothing counted. A read is counted once, as what it turns out to be: the
// registrations it would spend, the address's and its /48's, are reserved
// before it, given back if it finds a mailbox or a revocation, and kept if it
// finds nothing, when they bound the statement's signatures and the pass
// that follow. Where they are spent, the read is a lookup's, a miss of the
// caller's address reserved for it (lookup): nothing found is refused for
// the registrations, its miss kept, and a read the misses refuse is refused
// for them.
//
// A registration is held to what is kept of the address, mailbox or none: 410
// while the address is revoked, and nothing under a certificate its
// identity's revocation of certificates covers.
func (s *Server) register(w http.ResponseWriter, r *http.Request) error {
	h, err := pathAddr(r)
	if err != nil {
		return err
	}
	var req protocol.RegisterRequest
	if err := decodeBody(w, r, registerLimit, &req); err != nil {
		return err
	}
	if err := required("identity", req.Identity, "prekey", req.Prekey, "prekey_signature", req.PrekeySignature); err != nil {
		return err
	}
	if err := certificatePair(req.Certificate, req.CertificateSignature); err != nil {
		return err
	}
	if protocol.AddressOf(req.Identity) != h {
		return fail(protocol.CodeIdentityMismatch, hintDocument, "the identity document does not hash to the address")
	}
	// The document's form, then its key's type (PROTOCOL.md §11.7 steps 3
	// and 4). A well-formed document of a key type the protocol does not
	// define is neither malformed nor a bad key.
	id, err := protocol.ParseIdentity(req.Identity)
	switch {
	case errors.Is(err, protocol.ErrIdentityType):
		return fail(protocol.CodeUnsupportedKeyType, "make a mailbox whose identity is an ML-DSA-87 key, as dromas init does",
			"this server registers identities of one key type, ML-DSA-87")
	case err != nil:
		return failErr(protocol.CodeIdentityMismatch, hintDocument, err)
	}
	// A mailbox registered, or an address its identity revoked, is answered from
	// what is kept of the address, whatever the statement and however many
	// registrations the address has spent (PROTOCOL.md §11.7 step 5, §11.5):
	// from memory, with nothing counted, or from one read.
	cur, known := s.store.Known(h)
	if known && settled(cur) {
		return s.registered(w, r, cur, &req, false)
	}
	// The read is counted as what it turns out to be: under the
	// registrations it would spend, reserved before it, given back if it
	// finds a mailbox or a revocation and kept if it finds nothing (LIMITS.md
	// rule 4). Where they are spent it is a lookup's, under a miss, and only
	// a mailbox or a revocation it finds answers: nothing found is refused for
	// the registrations, and its miss is kept.
	g, refused := s.reserveRegistration(r, "")
	if refused != nil {
		read, err := s.lookup(r, h)
		switch {
		case err != nil:
			return err
		case settled(read):
			return s.registered(w, r, read, &req, false)
		}
		return refused
	}
	defer func() { g.release(s.now()) }() // settled below, but for a panic
	cur, err = s.mailbox(r.Context(), h)
	if err != nil {
		return err
	}
	if settled(cur) {
		g.release(s.now())
		return s.registered(w, r, cur, &req, false)
	}
	// A registration that would make a mailbox: the counts kept here bound the
	// signatures and the pass that follow, which reserve no miss of their own.
	g.keep()
	p, signer, err := s.checkPrekey(id, req.Prekey, req.PrekeySignature, req.Certificate, req.CertificateSignature, nil)
	if err != nil {
		return err
	}
	// A certificate the revocation of certificates held covers, before the
	// pass (PROTOCOL.md §11.7 step 6). It covers certificates only.
	if cur != nil { // an address with no mailbox whose identity revoked certificates
		if listed, err := cur.listed(signer.Rank()); err != nil {
			return err
		} else if listed {
			return statementRevoked()
		}
	}
	// The pass, by the signer of the statement: the identity, or a working
	// key under the certificate, which shows the identity chose that key;
	// and a pass, which runs out at most protocol.MaxPassLifetime ahead,
	// shows that its holder was here within that time.
	if err := s.checkPassBounded(r, h, takesStatement(req.Identity, signer, req.Certificate, req.CertificateSignature)); err != nil {
		return err
	}
	// No mailbox is registered here: an If-Match is false, and If-None-Match: *
	// holds (precondition). The write holds it, a record created only where
	// the address has none: one registered meanwhile answers from its
	// record, below, where If-None-Match: * is false.
	if err := precondition(r, targetState{hint: hintConditions}); err != nil {
		return err
	}
	now := s.now()
	b := &Mailbox{
		Addr:           h,
		Identity:       req.Identity,
		State:          Active,
		Statement:      req.Prekey,
		Signature:      req.PrekeySignature,
		Prekey:         p,
		Certificate:    req.Certificate,
		CertificateSig: req.CertificateSignature,
		Rank:           signer.Rank(),
		Signer:         signerHash(signer),
		Created:        now,
		Expires:        keep(time.Time{}, p, signer),
	}
	if cur != nil { // an address whose identity revoked certificates: what it revoked is kept with the mailbox
		b.RevokedCerts, b.RevokedCertsSig = cur.RevokedCerts, cur.RevokedCertsSig
	}
	err = s.store.CreateMailbox(detached(r.Context()), b)
	if err == nil {
		writeJSON(w, http.StatusCreated, struct{}{})
		return nil
	}
	// The address has a record, or may have one this write made, whose
	// outcome is unknown: the record answers, as for a mailbox registered
	// before (dromas-dev/dromas-client#411 item 2), and no count of the
	// client's retry depends on the write.
	// The address is revoked, or its certificates through the statement's,
	// by a revocation the read before the write did not show (another
	// process's: ErrStale): the address, read again, answers.
	exists, revoked := errors.Is(err, ErrExists), errors.Is(err, ErrStale)
	if !exists && !revoked && !mayHaveApplied(err) {
		return err
	}
	read, rerr := s.mailbox(r.Context(), h)
	switch {
	case rerr != nil:
		return rerr
	case settled(read):
		answer := s.registered(w, r, read, &req, true)
		if answer == nil && exists { // the identical registration another request made: this one made nothing
			g.refund(s.now())
		}
		return answer
	case revoked:
		return statementRevoked()
	case !exists:
		return err // the record does not hold it: its client sends it again
	}
	busy := fail(protocol.CodeUnavailable, "retry", "this mailbox is being registered") // a read that does not see the record yet
	busy.retryAfter = time.Second
	return busy
}

// certificatePair refuses a body with a certificate and no identity's
// signature over it, or the signature without the certificate
// (PROTOCOL.md §5.2, §11.7 step 2), naming the member it lacks.
func certificatePair(cert, sig protocol.Bytes) error {
	switch {
	case cert != nil && sig == nil:
		return required("certificate_signature", sig)
	case cert == nil && sig != nil:
		return required("certificate", cert)
	}
	return nil
}

// statementRevoked is the answer to a prekey statement under a certificate the
// address's revocation of certificates covers (PROTOCOL.md §10.2): one at or
// below it.
func statementRevoked() *problem {
	return fail(protocol.CodeCertificateRevoked, "certify a new working key above the revocation of certificates: dromas prekey renew where the identity can sign, or dromas cert request for the identity's holder to certify", "the statement is signed under a certificate this address's revocation of certificates covers")
}

// settled reports whether what is held of an address answers a registration
// from itself: a mailbox that is registered, or an address that is revoked.
func settled(b *Mailbox) bool { return b.open() || b != nil && b.State == Revoked }

// registered answers a registration of a mailbox that is registered, or of an
// address that is revoked, from its record: registration never changes it.
// An identical retry, whose identity document, statement and certificate
// statement are byte for byte the record's whatever their signatures
// (PROTOCOL.md §2.3), is answered 200 once its pass, by the identity or the
// mailbox's current signer, is checked; nothing else is, and the record keeps
// what it stored, its signatures included. A signer the identity's revocation of
// certificates covers signs nothing this server takes, the mailbox's current
// statement sent again included, so it is refused before the pass, as a
// prekey upload's identical retry is (PROTOCOL.md §10.2).
//
// A registration answered from what is kept of its address, held in memory
// or read, spends no registrations count, so the retry is a renewal's
// identical retry in all but its route: its pass is checked as any call's
// is (checkPass), and the mailbox's calls are spent once it passes. bounded is true
// for the one registration that meets a mailbox at its write, registered by
// another request meanwhile or by its own write whose outcome is unknown:
// its registrations counts were taken, and they bound the pass's check
// (checkPassBounded), which its own statement's pass has passed already
// where the mailbox is the one it sent; register gives them back where
// another request made it.
func (s *Server) registered(w http.ResponseWriter, r *http.Request, cur *Mailbox, req *protocol.RegisterRequest, bounded bool) error {
	switch {
	case cur.State == Revoked:
		return revokedWith(cur)
	case !bytes.Equal(cur.Identity, req.Identity) || !bytes.Equal(cur.Statement, req.Prekey) || !bytes.Equal(cur.Certificate, req.Certificate):
		return fail(protocol.CodeMailboxAlreadyExists, "registered: to replace its prekey, dromas prekey renew", "this address is registered with another prekey")
	}
	if listed, err := cur.listed(cur.Rank); err != nil {
		return err
	} else if listed {
		return statementRevoked()
	}
	if bounded {
		if err := s.checkPassBounded(r, cur.Addr, takesRecord(cur)); err != nil {
			return err
		}
	} else {
		if err := s.checkPass(r, cur.Addr, takesRecord(cur), nil); err != nil {
			return err
		}
		// The mailbox's calls, with whatever its account lifts, read from the
		// record this answers from: the address is read no second time.
		lim, err := s.limitsFor(r.Context(), cur)
		if err != nil {
			return err
		}
		if err := s.spendCall(cur.Addr, lim); err != nil {
			return err
		}
	}
	if err := precondition(r, targetState{exists: true, hint: hintConditions}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct{}{}) // an identical retry
	return nil
}

// take makes p, the statement req brings, signed by signer, mailbox b's
// current prekey statement, with the certificate req brings beside it where
// signer is a working key (PROTOCOL.md §11.9), in place of the one before,
// whatever its key: a new
// key each renewal is the client's rule (PROTOCOL.md §12.4). The record's
// expiry is raised to when nothing of the new statement is valid, if that is
// later (keep).
func take(b *Mailbox, req *protocol.PrekeyRequest, p *protocol.Prekey, signer *protocol.Signer) {
	b.Statement, b.Signature, b.Prekey = req.Prekey, req.PrekeySignature, p
	b.Certificate, b.CertificateSig = req.Certificate, req.CertificateSignature
	b.Rank, b.Signer = signer.Rank(), signerHash(signer)
	b.Expires = keep(b.Expires, p, signer)
}

// checkPrekey verifies a prekey statement of the identity id's mailbox,
// signed by the identity, with no certificate beside it, or by a working key
// under the certificate cert beside it, which the identity signed (certSig),
// as the statement's rank names (protocol.VerifyPrekey), and one that could be published now, not
// expired and ending at most protocol.MaxPrekeyLifetime from now, which is an
// hour past what a client asks for. It returns the signer too: holding it to
// the revocation of certificates held, and to the mailbox's order, is the
// caller's.
//
// A certificate is held to the sanity refusals, each exact at this server's
// clock (PROTOCOL.md §11.7): begun, not ended, and, unless it is current, the
// certificate of the mailbox's current statement, byte for byte, running no
// longer than Limits.MaxCertificateLifetime. The maximum is for a certificate first
// taken: a renewal under the current one is not held to the maximum again,
// so a lower maximum strands no mailbox under a certificate taken before.
//
// A refusal for a time states what this clock reads: a client makes its
// certificate and its statement with an hour of room (PROTOCOL.md §3.4), so
// one of these is nearly always the caller's clock, and a new statement
// signed by the same clock would be refused the same way.
func (s *Server) checkPrekey(id *protocol.Identity, statement, sig, cert, certSig, current []byte) (*protocol.Prekey, *protocol.Signer, error) {
	const (
		check   = ": check it, then dromas init for a new mailbox, dromas prekey renew for one in use"
		early   = "a certificate starts an hour before it is made, so this machine's clock reads more than an hour ahead of the server's" + check
		tooLong = "a client signs a prekey for no longer than the protocol's prekey lifetime, so this machine's clock reads more than an hour ahead of the server's" + check
	)
	now := s.now()
	p, signer, err := protocol.VerifyPrekey(id, statement, sig, cert, certSig, now)
	switch {
	case errors.Is(err, protocol.ErrCertificateNotBegun):
		return nil, nil, failErr(protocol.CodeInvalidValidityPeriod, early, err)
	case errors.Is(err, protocol.ErrCertificateTime):
		return nil, nil, failErr(protocol.CodeInvalidValidityPeriod, "sign a new prekey statement: dromas prekey renew", err)
	case err != nil:
		return nil, nil, failErr(protocol.CodeInvalidKey, "sign a new prekey statement: dromas prekey renew", err)
	}
	if c := signer.Certificate(); c != nil && !bytes.Equal(c.Statement(), current) {
		if limit := s.limits().maxCertificate(); uint64(max(c.Lifetime(), 0)/time.Second) > limit {
			return nil, nil, fail(protocol.CodeCertificateLifetimeTooLong, "certify a new working key for no longer than this server's maximum, max_certificate_lifetime_seconds in GET /v1/: dromas prekey renew where the identity can sign, or dromas cert request for the identity's holder to certify",
				"the certificate runs longer than this server takes one for, %d seconds", maxLifetimeValue(limit))
		}
	}
	if err := p.CheckLifetime(now); err != nil {
		if p.Expired(now) {
			return nil, nil, failErr(protocol.CodeInvalidValidityPeriod, "sign a new prekey statement: dromas prekey renew", err)
		}
		return nil, nil, failErr(protocol.CodeInvalidValidityPeriod, tooLong, err)
	}
	return p, signer, nil
}

// prekey is PUT /v1/<address>/prekey (PROTOCOL.md §11.9). The authority is a
// statement ordered after the current one, signed by the identity or under a
// certificate of the identity, with a pass by that same signer or by the
// identity: no pass by the mailbox's current one is needed, which is how a
// mailbox that lost its working key comes back, and how a mailbox moves to
// its first certificate.
//
// A mailbox's statements are ordered by their signer's rank first, 0 for the
// identity and a certificate's serial for a working key, and by their own
// serial second (PROTOCOL.md §5.3), so they are one way: once a statement
// under a certificate is taken, one the identity signs stands below it and is
// refused. A prekey published at the highest serial there is, by whoever took
// a working key, holds nothing: the mailbox's next certificate passes it.
//
// What could not be taken even if it verified is refused before any
// signature is checked: the statement's place in that order is read from it
// unverified (protocol.PrekeyOrder), and a statement the mailbox holds already is
// answered from its record.
//
// The pass is read only after the body, so until then the call is its
// address's: it spends the address's flood budget at the gate, whatever it
// carries, as a registration and a revocation do, and none of the mailbox's
// budgets until its pass is checked.
func (s *Server) prekey(w http.ResponseWriter, r *http.Request) error {
	h, err := pathAddr(r)
	if err != nil {
		return err
	}
	var req protocol.PrekeyRequest
	if err := decodeBody(w, r, registerLimit, &req); err != nil {
		return err
	}
	if err := required("prekey", req.Prekey, "prekey_signature", req.PrekeySignature); err != nil {
		return err
	}
	if err := certificatePair(req.Certificate, req.CertificateSignature); err != nil {
		return err
	}
	b, err := s.lookup(r, h)
	switch {
	case err != nil:
		return err
	case b != nil && b.State == Revoked:
		return revokedWith(b)
	case !b.open(): // a mailbox the server forgot comes back by a registration (PROTOCOL.md §12.4)
		return noSuchMailbox
	}
	id, err := protocol.ParseIdentity(b.Identity)
	if err != nil {
		return err
	}
	refusedRevoked := statementRevoked()
	// An identical retry, its statement and its certificate statement the
	// record's byte for byte, whatever their signatures (PROTOCOL.md §2.3):
	// it was verified when it was stored, so only its pass is checked, and
	// nothing changes, the record keeping the signatures it stored. A signer
	// the identity's revocation of certificates covers signs nothing this
	// server takes, the mailbox's current statement sent again included
	// (PROTOCOL.md §10.2).
	if bytes.Equal(req.Prekey, b.Statement) && bytes.Equal(req.Certificate, b.Certificate) {
		if listed, err := b.listed(b.Rank); err != nil {
			return err
		} else if listed {
			return refusedRevoked
		}
		if err := s.checkPass(r, h, takesRecord(b), nil); err != nil {
			return err
		}
		if err := s.spendOwner(r.Context(), h); err != nil {
			return err
		}
		if err := precondition(r, targetState{exists: true, hint: hintConditions}); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, struct{}{})
		return nil
	}
	// Where it would stand, read before anything is verified. The mailbox moves
	// to a signer of a higher rank, at any prekey serial, or stays with its
	// current one at a higher serial: never back to a lower rank, never to
	// another signer of the same rank, and never to one its identity's
	// revocation of certificates covers. The rank is compared as a number:
	// the identity ranks 0, below every certificate.
	o, err := protocol.PrekeyOrder(req.Prekey, req.Certificate)
	if err != nil {
		if err := s.failed(r); err != nil {
			return err
		}
		return failErr(protocol.CodeInvalidKey, "sign a new prekey statement: dromas prekey renew", err)
	}
	if listed, err := b.listed(o.Rank); err != nil {
		return err
	} else if listed {
		return refusedRevoked
	}
	if o.Rank < b.Rank || (o.Rank == b.Rank && o.Signer != b.Signer) {
		if b.Rank == 0 {
			return fail(protocol.CodeCertificateSuperseded, "sign the prekey with the mailbox's identity, or under a certificate: dromas prekey renew", "the statement must be signed by the mailbox's identity or under a certificate")
		}
		return fail(protocol.CodeCertificateSuperseded, "certify a new working key at a higher serial: dromas prekey renew where the identity can sign, or dromas cert request for the identity's holder to certify", "the certificate's serial must be above %d, or the certificate be the mailbox's current one", certificateSerialValue(b.Rank))
	}
	if o.Rank == b.Rank && o.Serial <= b.Prekey.Serial {
		return fail(protocol.CodeSerialTooLow, "a newer prekey is already published: dromas prekey renew takes the next serial", "under the mailbox's current signer the serial must be above %d", prekeySerialValue(b.Prekey.Serial))
	}
	p, signer, err := s.checkPrekey(id, req.Prekey, req.PrekeySignature, req.Certificate, req.CertificateSignature, b.Certificate)
	if err == nil && (signer.Rank() != o.Rank || signerHash(signer) != o.Signer || p.Serial != o.Serial) {
		err = fail(protocol.CodeInvalidKey, "sign a new prekey statement: dromas prekey renew", "the statement does not read the same verified as unverified")
	}
	if err != nil {
		return err
	}
	if err := s.checkPass(r, h, takesStatement(b.Identity, signer, req.Certificate, req.CertificateSignature), nil); err != nil {
		return err
	}
	// A renewal by the mailbox's current signer spends the mailbox's calls and
	// its renewals. One under a later certificate is its identity's act, and
	// spends its certificates alone: a statement the identity certified is all
	// that reaches here, past checkPrekey and checkPass, so whoever holds the
	// current working key and spends the calls and the renewals does not hold
	// it back (PROTOCOL.md §11.5, §15.5). The current signer's two are read
	// together, so a refusal of either gives the longer wait (longest). A
	// mailbox's first certificate, after statements its identity signed, is a
	// renewal by a later signer, and counted so. One while the revocation of
	// certificates held covers the mailbox's current certificate spends none
	// of the mailbox's counts: it replaces what the identity revoked, each raise
	// of which is counted (revoke). The gate counted it against its address's
	// flood budget, as every renewal is. Let's Encrypt exempts more renewals
	// than this, from every limit: why ours differs is PRECEDENTS.md § Limits in the
	// client repo.
	var count []perDay
	if signer.Rank() == b.Rank {
		count = []perDay{s.renewalsADay()}
		if err := s.spendOwner(r.Context(), h, count...); err != nil {
			return err
		}
	} else if replaces, err := b.listed(b.Rank); err != nil {
		return err
	} else if !replaces {
		count = []perDay{s.certificatesADay()}
	}
	// The write holds what an If-Match held, the record at the version read.
	if err := precondition(r, targetState{exists: true, hint: hintConditions}); err != nil {
		return err
	}
	var counted *reservation // nil, so kept and given back as nothing, when the renewal is not counted
	if len(count) > 0 {
		var ok bool
		var wait time.Duration
		if counted, ok, wait = count[0].bs.reserve(r.Context(), h.String(), s.now); !ok {
			return count[0].refusal(wait)
		}
	}
	stored := false // or may have been: the count is kept then (mayHaveApplied)
	defer func() {
		if stored {
			counted.keep()
		} else {
			counted.release(s.now())
		}
	}()
	take(b, &req, p, signer)
	if err := s.store.UpdateMailbox(detached(r.Context()), b); err != nil {
		stored = mayHaveApplied(err)
		if errors.Is(err, ErrStale) {
			return fail(protocol.CodeConcurrentModification, "retry: dromas prekey renew", "the mailbox changed during the request")
		}
		return err
	}
	stored = true
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

// getMailbox is GET /v1/<address>, the one read of a mailbox: everything a sender
// needs before it posts, which is the identity document, the current prekey
// statement with its signature, its certificate where a working key signs it,
// and the revocation of its certificates held (PROTOCOL.md §11.8). A revoked
// address is 410 with its record, which proves itself: a client takes
// "revoked" on nothing less, and needs no second call for it. An address
// with no mailbox is 404, whatever its identity revoked of its certificates.
// It takes no pass: it is public, and the gate counts it by the address it
// comes from, whatever Authorization it carries, which nothing here reads
// (PROTOCOL.md §11.8, §11.5; dromas-dev/dromas-client#352). It carries a
// weak ETag, lookupTag: a lookup whose If-None-Match names it is 304, which
// the gate has counted as any lookup (dromas-dev/dromas-client#894).
func (s *Server) getMailbox(w http.ResponseWriter, r *http.Request) error {
	h, err := pathAddr(r)
	if err != nil {
		return err
	}
	b, err := s.lookup(r, h)
	switch {
	case err != nil:
		return err
	case b != nil && b.State == Revoked:
		return revokedWith(b)
	case !b.open():
		return noSuchMailbox
	}
	body, err := jsonBytes(protocol.MailboxResponse{
		Identity: b.Identity, Prekey: b.Statement, PrekeySignature: b.Signature,
		Certificate: b.Certificate, CertificateSignature: b.CertificateSig,
		RevokedCertificates: b.RevokedCerts, RevokedCertificatesSignature: b.RevokedCertsSig,
	})
	if err != nil {
		return err
	}
	tag := lookupTag(body)
	if err := precondition(r, targetState{exists: true, tag: tag, hint: hintConditions}); err != nil {
		return err
	}
	hdr := w.Header()
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", "application/json")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return nil
}

// lookupTag is a lookup's ETag: weak, as PROTOCOL.md §11.8 has it (RFC 9110
// §8.8.1), and otherwise entityTag of the JSON, so it changes whenever the
// answer's content does, needs nothing stored, and every process makes the
// same one.
func lookupTag(body []byte) string { return "W/" + entityTag(body) }

// getRevocations is GET /v1/<address>/revocation (PROTOCOL.md §11.15): the
// record this server holds of the address, with a mailbox here or none, or 404
// revocation_not_found. A reader asks it of each sender in a drain (PROTOCOL.md §12.3,
// check 7), and a mailbox asks it of its own address where this server holds no
// mailbox for it. It takes no pass, as the PUT beside it takes none.
func (s *Server) getRevocations(w http.ResponseWriter, r *http.Request) error {
	h, err := pathAddr(r)
	if err != nil {
		return err
	}
	b, err := s.lookup(r, h)
	switch {
	case err != nil:
		return err
	case !b.holdsRevocations():
		return fail(protocol.CodeRevocationNotFound, "nothing to do: this server holds no revocation of that address. That is its word, and the mailbox's owner may hold a record of one", "no revocation of this address is held here")
	}
	if err := precondition(r, targetState{exists: true, hint: hintConditions}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, b.record())
	return nil
}

// What to do about a body that is not a revocation of the address, or not
// one of its certificates.
const (
	hintRevocation   = "a revocation is the identity key's own signature over its fixed statement, with the identity document: dromas revocation make prints the record"
	hintRevokedCerts = "a revocation of certificates is signed by the identity key itself, and sent with the identity document: dromas cert revoke-earlier makes and publishes one"
)

// revoke is PUT /v1/<address>/revocation: the identity document with what
// the identity itself has signed about the address. No pass: a working key
// can be stolen without the identity and must not be able to end the address
// or to revoke a certificate, and an owner who lost the mailbox holds no working
// key at all. The signature is the whole authority, and it may have been made
// long ago. So the call is its address's to pay for, as every call with no
// pass is.
//
// What is revoked is kept with or without a mailbox, in the address's
// revocations row, for good: for a mailbox that is registered, swept by the
// TTL or never registered. Keeping it for an address this server
// holds nothing of is a record kept for good, so that one is counted as a
// registration is, against its caller's address.
//
// A revocation of the address (PROTOCOL.md §11.15): the address is revoked
// for good, its mailbox's messages and record are deleted, and the signature is kept
// and served (revocations).
//
// A revocation of certificates (PROTOCOL.md §10.2): the address goes on.
// It revokes every certificate through a serial, and the highest stands: one
// through a lower serial than the one held is refused, and the same one again
// changes nothing. From then on no pass and no prekey statement under a
// revoked certificate is taken, and nobody is told to encrypt to a prekey
// under one. A raise of it is the identity's act, counted per mailbox on its own
// (Limits.CertificateRevocationsPerDay), so no renewal holds it back; the
// renewal that replaces the certificate it revokes is then not counted
// (prekey). The revocation of the address is counted against no mailbox.
//
// A body may carry both. What could change nothing is answered from the
// record before any signature is checked: anything for a mailbox already
// revoked, and a revocation of certificates through a serial no higher than
// the one held. Both kinds of statement are public, and more than one set of
// bytes verifies for each, so one sent back must cost no signature check.
// Everything else in the body is checked before anything is changed; the
// flood budget the call spent at the gate bounds those checks (gate).
func (s *Server) revoke(w http.ResponseWriter, r *http.Request) error {
	h, err := pathAddr(r)
	if err != nil {
		return err
	}
	data, err := readBody(w, r, registerLimit)
	if err != nil {
		return err
	}
	b, err := s.lookup(r, h)
	if err != nil {
		return err
	}
	// A revoked address takes nothing more, whatever the body (PROTOCOL.md
	// §11.15, ahead of every other refusal of this call): it is ended, and
	// that says which of its certificates still stand. Its mailbox's messages
	// and record are deleted again while memory shows them, as they are when
	// the first delete failed: a revocation sent back must not draw a read of
	// the messages table each time.
	if b != nil && b.State == Revoked {
		if err := s.deleteHeld(detached(r.Context()), b); err != nil {
			return err
		}
		return revokedWith(b)
	}
	var req protocol.Revocations
	if err := decodeRecord(data, &req); err != nil {
		return err
	}
	if err := required("identity", req.Identity); err != nil {
		return err
	}
	hasCerts := req.RevokedCertificates != nil || req.RevokedCertificatesSignature != nil
	if hasCerts {
		err = required("revoked_certificates", req.RevokedCertificates, "revoked_certificates_signature", req.RevokedCertificatesSignature)
	} else {
		err = required("revocation_signature", req.Revocation)
	}
	if err != nil {
		return err
	}
	if protocol.AddressOf(req.Identity) != h {
		return fail(protocol.CodeIdentityMismatch, hintDocument, "the identity document does not hash to the address")
	}
	var held *protocol.RevokedCertificates
	if b != nil && len(b.RevokedCerts) > 0 {
		if held, err = protocol.ParseRevokedCertificates(b.RevokedCerts); err != nil {
			return fmt.Errorf("the stored revocation of certificates: %w", err)
		}
	}
	// A revocation of certificates that reaches no higher than the one held
	// changes nothing, whether or not it verifies: read before it is checked.
	if hasCerts && held != nil {
		if f, err := protocol.ParseRevokedCertificates(req.RevokedCertificates); err == nil && f.Address == h && f.Through <= held.Through {
			switch {
			case req.Revocation != nil:
				hasCerts = false // the revocation of the address is the body's one change
			case f.Through == held.Through:
				if err := precondition(r, targetState{exists: true, hint: hintConditions}); err != nil {
					return err
				}
				writeJSON(w, http.StatusOK, struct{}{})
				return nil
			default: // refused from what is held, before the preconditions, so as without them (PROTOCOL.md §11.2, RFC 9110 §13.2.1)
				return fail(protocol.CodeSerialTooLow, "GET the same path for the one held: it covers every certificate yours does", "a revocation of this address's certificates through serial %d is held, and nothing revokes fewer", throughValue(held.Through))
			}
		}
	}
	// What is held of the address is known here, before the counts and the
	// signatures: the revocations GET …/revocation would answer, or none.
	// The write holds what they held of it (expected).
	if err := precondition(r, targetState{exists: b.holdsRevocations(), hint: hintConditions}); err != nil {
		return err
	}
	if b == nil {
		if err := s.spendRegistration(r, ": keeping a revocation of an address this server holds nothing of is counted as one"); err != nil {
			return err
		}
	}
	// The revocation of the address first: one that does not verify refuses
	// the body, a revocation of certificates beside it included, and one that
	// verifies is kept whatever is beside it (PROTOCOL.md §11.15).
	if req.Revocation != nil {
		if _, err := protocol.VerifyRevocation(h, req.Identity, req.Revocation); err != nil {
			return fail(protocol.CodeInvalidRevocation, hintRevocation, "this is not a revocation of this address")
		}
	}
	var certs *protocol.RevokedCertificates
	if hasCerts {
		if certs, err = protocol.VerifyRevokedCertificates(h, req.Identity, req.RevokedCertificates, req.RevokedCertificatesSignature); err != nil {
			if req.Revocation == nil {
				return fail(protocol.CodeInvalidRevocation, hintRevokedCerts, "this is not a revocation of this address's certificates")
			}
			certs = nil // beside a revocation of the address that verifies, it counts for nothing
		}
	}
	rv := &Revocations{Identity: req.Identity}
	status, raised := http.StatusOK, false
	if certs != nil && (held == nil || certs.Through > held.Through) {
		rv.Certs, rv.CertsSig, rv.Through, raised = req.RevokedCertificates, req.RevokedCertificatesSignature, certs.Through, true
	}
	var raise *reservation // nil, so kept and given back as nothing, unless a raise alone is counted
	if req.Revocation != nil {
		rv.Address, status = req.Revocation, http.StatusCreated
	} else if raised {
		var ok bool
		var wait time.Duration
		if raise, ok, wait = s.raises.reserve(r.Context(), h.String(), s.now); !ok {
			return s.raisesADay().refusal(wait)
		}
	}
	defer func() { raise.release(s.now()) }() // settled below, but for a panic
	if raised || req.Revocation != nil {
		if err := s.store.Revoke(detached(r.Context()), h, rv, expected(r)); err != nil {
			if mayHaveApplied(err) {
				raise.keep()
			} else {
				raise.release(s.now())
			}
			if errors.Is(err, ErrStale) {
				return fail(protocol.CodeConcurrentModification, "retry", "the mailbox changed during the request")
			}
			return err
		}
		raise.keep()
	}
	// Once the address is revoked: a message that arrived around the write is
	// never served, this deletes it sooner than its expiry would, and then
	// the mailbox's record goes.
	if req.Revocation != nil && b.hasRecord() {
		if err := s.purge(detached(r.Context()), b); err != nil {
			return err
		}
	}
	writeJSON(w, status, struct{}{})
	return nil
}

// deleteHeld deletes what is left of revoked address b's mailbox where memory
// holds the address (Store.Held), while memory shows the mailbox holding messages or
// a record is left beside the revocation, by a delete that failed or a
// registration that raced it: by the one purge of the address in flight
// (purge). Its caller carries no pass, so elsewhere it
// loads nothing and changes nothing, and what is left waits for its expiry,
// served to nobody (ARCHITECTURE.md § Startup). The record stays there too,
// until its expires_at (ARCHITECTURE.md § The sweep).
func (s *Server) deleteHeld(ctx context.Context, b *Mailbox) error {
	if _, held := s.store.Held(b.Addr); !held {
		return nil
	}
	if n, err := s.store.Count(ctx, b.Addr); err != nil {
		return err
	} else if n == 0 && !b.hasRecord() {
		return nil
	}
	return s.purge(ctx, b)
}

// purge deletes what is left of revoked address b's mailbox: its messages, then its
// record if one is left. One purge of an address is in flight at a time, on
// a context apart from any one request, and a call that comes meanwhile
// waits for it and gets its result, starting nothing
// (dromas-dev/dromas-server#29): a revocation sent for a revoked mailbox
// carries no pass and costs no signature check, so anyone can send one, and
// each would otherwise start a whole delete of the mailbox's messages of its own.
func (s *Server) purge(ctx context.Context, b *Mailbox) error {
	_, err, _ := s.purges.Do(string(b.Addr[:]), func() (any, error) {
		ctx := context.WithoutCancel(ctx)
		if err := s.store.DeleteMessages(ctx, b.Addr); err != nil {
			return nil, err
		}
		if b.hasRecord() {
			return nil, s.store.DeleteMailbox(ctx, b.Addr)
		}
		return nil, nil
	})
	return err
}
