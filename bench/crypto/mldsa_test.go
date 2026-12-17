package crypto

import (
	"crypto/mldsa"
	"strings"
	"testing"
)

// A pass statement, as a mailbox signs one (PROTOCOL.md §8): the tag, an
// address of 79 characters, a rank, a server name and a time.
var passStatement = []byte("dromas-pass-v1\n" + strings.Repeat("a", 79) + "\n1781000000\ndromas.dev\n2026-12-16T00:00:00Z\n")

// What the server does for each new pass: one ML-DSA-87 verify of the pass
// statement, and one more of the certificate statement, of about 3,580
// bytes, for a pass under a certificate.
func BenchmarkMLDSA87VerifyPass(b *testing.B) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		b.Fatal(err)
	}
	sig, err := key.Sign(nil, passStatement, &mldsa.Options{})
	if err != nil {
		b.Fatal(err)
	}
	pub := key.PublicKey()
	b.ResetTimer()
	for b.Loop() {
		if mldsa.Verify(pub, passStatement, sig, &mldsa.Options{}) != nil {
			b.Fatal("bad")
		}
	}
}

// Same, with a signature a bit off: the refusal an attacker drives.
func BenchmarkMLDSA87VerifyPassReject(b *testing.B) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		b.Fatal(err)
	}
	sig, err := key.Sign(nil, passStatement, &mldsa.Options{})
	if err != nil {
		b.Fatal(err)
	}
	sig[100] ^= 1
	pub := key.PublicKey()
	b.ResetTimer()
	for b.Loop() {
		if mldsa.Verify(pub, passStatement, sig, &mldsa.Options{}) == nil {
			b.Fatal("accepted")
		}
	}
}
