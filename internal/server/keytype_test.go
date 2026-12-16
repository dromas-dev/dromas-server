package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// A pass names its signer by its rank, and the server verifies it under that
// signer's key alone (PROTOCOL.md §5.2, §8). A mailbox's address and its
// certificate's serial are public, so anyone can make a pass that names a
// mailbox's identity, or its current certificate, and sign it with a key of
// their own: the rank matches, and the signature is what refuses it.
func TestAPassNamingAMailboxsSignerSignedByAnotherKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	for _, working := range []bool{false, true} {
		victim := e.raw()
		serial := uint64(1)
		if working {
			serial = victim.registerCertified(protocol.MaxPrekeyLifetime)
		} else {
			victim.register(protocol.MaxPrekeyLifetime)
		}
		thief := newKey(t)
		pass, _, err := protocol.NewPass(thief, victim.id.Address(), victim.by[serial].rank(), e.name(), e.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		e.want(e.do("GET", victim.path("/messages"), nil, pass), 401, protocol.CodeInvalidPass)
		// Control: the victim's own pass, by the same signer, is taken.
		e.want(e.do("GET", victim.path("/messages"), nil, victim.pass(serial)), 200, "")
	}
}

// The identity's signature on a certificate is checked on every new pass,
// and not only when the certificate is put on record. So a record that holds
// a certificate its identity never signed gives no pass, however it came to be
// there: it takes a fault in the server or in its store, and this is the check
// that would catch one. The refusal is certificate_superseded (PROTOCOL.md §8).
func TestACertificateOnRecordThatTheIdentityDidNotSign(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	now := e.clock.Now()
	victim := e.raw()
	serial := victim.registerCertified(protocol.MaxPrekeyLifetime)
	a := victim.id.Address()
	// A certificate for this address and serial, in every rule, that another
	// key signed.
	work := newKey(t)
	statement, err := protocol.NewCertificateStatement(a, work.PublicKey(), serial, now, DefaultLimits().MaxCertificateLifetime)
	if err != nil {
		t.Fatal(err)
	}
	forged := e.raw().signer.sign(t, statement)
	onRecord := func(sig []byte) *Mailbox {
		t.Helper()
		b, err := e.store.Mailbox(ctx, a)
		if err != nil || b == nil {
			t.Fatalf("the mailbox's record: %v", err)
		}
		b.Certificate, b.CertificateSig, b.Signer = statement, sig, sha256.Sum256(statement)
		if err := e.store.UpdateMailbox(ctx, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := onRecord(forged)
	pass, _, err := protocol.NewPass(work, a, serial, e.name(), now)
	if err != nil {
		t.Fatal(err)
	}
	e.wantNotCurrent(e.do("GET", victim.path("/messages"), nil, pass), b.Rank)
	// And the mailbox's own pass, under the certificate its identity did
	// sign, is no longer under the one on record.
	e.wantNotCurrent(e.do("GET", victim.path("/messages"), nil, victim.pass(serial)), b.Rank)
	// Control: the same statement, signed by the identity, takes the same
	// pass: only the identity's signature refused it.
	onRecord(victim.signer.sign(t, statement))
	e.want(e.do("GET", victim.path("/messages"), nil, pass), 200, "")
}

// A pass the server remembers is taken until it runs out, and never past the
// end of the certificate it is under: a pass signed minutes before its
// certificate ends would otherwise outlive it in memory.
func TestARememberedPassEndsWithItsCertificate(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	r := e.raw().certified()
	work := newKey(t)
	// A certificate with five minutes left, and a prekey that ends with it.
	statement, err := protocol.CertificateStatement(r.id.Address(), 2, now.Add(-protocol.PassLifetime), now.Add(5*time.Minute), work.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := protocol.CheckCertificate(r.id, statement, r.signer.sign(t, statement), now)
	if err != nil {
		t.Fatal(err)
	}
	r.work[2] = &signer{key: work, cert: cert}
	r.prekeyUnder(r.work[2], 1, now.Add(5*time.Minute), nil)
	e.want(e.do("PUT", r.path(""), r.registration(1), r.pass(1)), 201, "")
	pass := r.pass(1) // good for protocol.PassLifetime, past the certificate's end
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
	e.clock.Add(4 * time.Minute)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
	e.clock.Add(2 * time.Minute) // the certificate has ended, and the pass has not
	e.want(e.do("GET", r.path("/messages"), nil, pass), 401, protocol.CodePassExpired)
}

// A server registers ML-DSA-87 identities, the one key type (PROTOCOL.md
// §4.1). A well-formed identity document of any other key type, a DER
// SubjectPublicKeyInfo of another algorithm, is answered with its own code,
// unsupported_key_type: it is neither a malformed document nor a bad key. Any
// other bytes after the tag line are identity_mismatch (§11.7 steps 3 and 4).
func TestAnIdentityOfAnotherKeyType(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	ml := e.raw()
	ml.prekey(1, now.Add(protocol.MaxPrekeyLifetime), nil)
	register := func(doc []byte) reply {
		t.Helper()
		return e.do("PUT", "/v1/"+protocol.AddressOf(doc).String(), protocol.RegisterRequest{Identity: doc, Prekey: ml.stmt[1], PrekeySignature: ml.sig[1]}, ml.pass(1))
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	other := append([]byte(protocol.IdentityTag+"\n"), der...)
	e.want(register(other), 400, protocol.CodeUnsupportedKeyType)
	doc := ml.id.Document()
	for name, bad := range map[string][]byte{
		"a byte after the key":      append(doc, 0),
		"the key cut short":         doc[:len(doc)-1],
		"no tag line":               doc[len(protocol.IdentityTag)+1:],
		"another algorithm, cut":    other[:len(other)-1],
		"another algorithm, a byte": append(other, 0),
	} {
		if r := register(bad); r.status != 400 || r.code() != protocol.CodeIdentityMismatch {
			t.Errorf("%s: got %d %s, want 400 %s", name, r.status, r.code(), protocol.CodeIdentityMismatch)
		}
	}
	// Control: the ML-DSA-87 document itself registers.
	e.want(register(doc), 201, "")
}
