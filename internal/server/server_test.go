package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/dromas-dev/dromas-client/api/apitest"
	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/protocol"
)

// The server's answers, checked over raw HTTP, against the status map
// (PROTOCOL.md §11.3) and the mailbox states (§11.6).

type reply struct {
	status int
	header http.Header
	body   []byte
}

// codeOf is the code of the API error a client's one call met.
func codeOf(err error) protocol.Code {
	if e, ok := errors.AsType[*client.APIError](err); ok {
		return e.Problem.Code
	}
	return ""
}

// tooLarge reports whether err is a content_too_large refusal whose limit is limit.
func tooLarge(err error, limit uint64) bool {
	e, ok := errors.AsType[*client.APIError](err)
	return ok && e.Problem.Code == protocol.CodeContentTooLarge && e.Problem.Limit != nil && *e.Problem.Limit == limit
}

// clockGap is how far the mailbox's clock read from the date on the server's
// answer, when err is a refusal the client read one on.
func clockGap(err error) time.Duration {
	if e, ok := errors.AsType[*client.APIError](err); ok && !e.Dated.IsZero() && !e.Read.IsZero() {
		return e.Read.Sub(e.Dated)
	}
	return 0
}

func (r reply) code() protocol.Code {
	return r.problem().Code
}

// problem is the reply's body read as an error's.
func (r reply) problem() protocol.Problem {
	var p protocol.Problem
	_ = json.Unmarshal(r.body, &p)
	return p
}

// quota is the limit a rate_limited answer names, and whom it says that
// limit counted the call against.
func (r reply) quota() (protocol.Quota, protocol.Subject) {
	var p protocol.Problem
	_ = json.Unmarshal(r.body, &p)
	return p.QuotaID, p.Subject
}

// limited checks that r is a 429 rate_limited naming the limit q, counted
// against q's subject.
func (e *env) limited(r reply, q protocol.Quota) {
	e.t.Helper()
	e.want(r, http.StatusTooManyRequests, protocol.CodeRateLimited)
	if got, by := r.quota(); got != q || by != q.Subject() {
		e.t.Fatalf("got the limit %q counted against %q, want %q: %s", got, by, q, r.body)
	}
}

// limitedBy reports whether err is a rate_limited naming the limit q.
func limitedBy(err error, q protocol.Quota) bool {
	var ae *client.APIError
	return errors.As(err, &ae) && ae.Problem.Code == protocol.CodeRateLimited && ae.Problem.QuotaID == q
}

// sealed is a send as the server reads one (PROTOCOL.md §11.10): the
// ciphertext, which is the body, and the serials of the prekey it is sealed
// to, which are the query.
type sealed struct {
	protocol.SendQuery
	ciphertext []byte
}

// sealedTo is a send of ciphertext to the prekey statement statement.
func sealedTo(statement, ciphertext []byte) sealed {
	return sealed{protocol.SendQuery{Statement: protocol.StatementHash(statement)}, ciphertext}
}

// do calls the server. A body of []byte is sent as it is, a sealed as a
// send sends it, and anything else as JSON.
func (e *env) do(method, path string, body any, pass string) reply {
	e.t.Helper()
	return e.doAs("", method, path, body, pass)
}

// doWith is do with header fields of its own, as name and value pairs.
func (e *env) doWith(method, path string, body any, pass string, headers ...string) reply {
	e.t.Helper()
	return e.doAs("", method, path, body, pass, headers...)
}

// doAs is do, calling the server by the name host when one is given, with
// any header fields as name and value pairs.
func (e *env) doAs(host, method, path string, body any, pass string, headers ...string) reply {
	e.t.Helper()
	var rd io.Reader
	ctype := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case sealed:
		rd, ctype, path = bytes.NewReader(b.ciphertext), protocol.CiphertextContentType, path+"?"+b.Encode()
	default:
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if host != "" {
		req.Host = host
	}
	if pass != "" {
		req.Header.Set("Authorization", pass)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := e.httpClient().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	r := reply{status: resp.StatusCode, header: resp.Header, body: b}
	if resp.StatusCode >= 400 && !r.noRoute() {
		var p protocol.Problem
		if err := json.Unmarshal(b, &p); err != nil || resp.Header.Get("Content-Type") != protocol.ProblemContentType ||
			p.Status != int64(resp.StatusCode) || p.Type != p.Code.TypeURI() || p.Code.Status() != resp.StatusCode {
			e.t.Fatalf("%s %s: %d is not a problem+json body matching the status map: %s", method, path, resp.StatusCode, b)
		}
		if got := resp.Header.Get("WWW-Authenticate"); (got == protocol.PassScheme) != (resp.StatusCode == http.StatusUnauthorized) {
			e.t.Fatalf("%s %s: %d with WWW-Authenticate %q", method, path, resp.StatusCode, got)
		}
	}
	return r
}

func (e *env) want(r reply, status int, code protocol.Code) {
	e.t.Helper()
	if r.status != status || (code != "" && r.code() != code) {
		e.t.Fatalf("got %d %s, want %d %s: %s", r.status, r.code(), status, code, r.body)
	}
}

// wantNoRoute is want of the router's plain 404: no route answers the
// request.
func (e *env) wantNoRoute(r reply) {
	e.t.Helper()
	if r.status != http.StatusNotFound || !r.noRoute() {
		e.t.Fatalf("got %d %s, want the router's plain 404: %s", r.status, r.header.Get("Content-Type"), r.body)
	}
}

// noRoute reports whether r is the router's own plain 404 or 405, which is
// no problem+json.
func (r reply) noRoute() bool {
	return (r.status == http.StatusNotFound || r.status == http.StatusMethodNotAllowed) && strings.HasPrefix(r.header.Get("Content-Type"), "text/plain")
}

// wantNotCurrent is want of a pass refused as under another certificate than
// the one the call takes a pass under, serial n, which the answer names
// (dromas-dev/dromas-server#66); n of 0 is the identity, and the answer
// names no certificate.
func (e *env) wantNotCurrent(r reply, n uint64) {
	e.t.Helper()
	e.want(r, http.StatusUnauthorized, protocol.CodeCertificateSuperseded)
	switch p := r.problem(); {
	case n == 0 && p.CertificateSerial != nil:
		e.t.Fatalf("certificate_superseded names certificate %d of a mailbox its identity signs for: %s", *p.CertificateSerial, r.body)
	case n != 0 && (p.CertificateSerial == nil || *p.CertificateSerial != n):
		e.t.Fatalf("certificate_superseded names certificate %v, want %d: %s", p.CertificateSerial, n, r.body)
	}
}

// name is the name the tests call the server by: the host of its URL.
// httpClient is the client that reaches e's server.
func (e *env) httpClient() *http.Client {
	if e.inMemory != nil {
		return e.inMemory
	}
	return http.DefaultClient
}

func (e *env) name() string { return strings.TrimPrefix(e.srv.URL, "http://") }

// signer is a key that signs what a mailbox says: its identity, with no
// certificate, or a working key under its certificate.
type signer struct {
	key  *mldsa.PrivateKey
	cert *protocol.Certificate
}

// newKey is a new ML-DSA-87 key.
func newKey(t testing.TB) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rank is the rank the signer signs at (PROTOCOL.md §5): its certificate's
// serial, and 0 for the identity.
func (s *signer) rank() uint64 {
	if s.cert == nil {
		return 0
	}
	return s.cert.Serial()
}

// certificate is the certificate a statement the signer signs travels with,
// and the identity's signature over it, as a body carries them: nil for the
// identity.
func (s *signer) certificate() (statement, signature protocol.Bytes) {
	if s.cert == nil {
		return nil, nil
	}
	return s.cert.Statement(), s.cert.Signature()
}

// sign is the signer's signature of message.
func (s *signer) sign(t testing.TB, message []byte) []byte {
	t.Helper()
	sig, err := protocol.Sign(s.key, message)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// request is a renewal of statement, signed by s with sig, its certificate
// beside it where s is a working key.
func (s *signer) request(statement, sig []byte) protocol.PrekeyRequest {
	cert, certSig := s.certificate()
	return protocol.PrekeyRequest{Prekey: statement, PrekeySignature: sig, Certificate: cert, CertificateSignature: certSig}
}

// passFor is a pass of mailbox a for the server called name, signed at the
// test's clock by signer: the identity, or a working key under its
// certificate.
func (e *env) passFor(s *signer, a protocol.Address, name string) string {
	e.t.Helper()
	now := e.clock.Now()
	k := fmt.Sprintf("%x %d %s %s %d", s.key.PublicKey().Bytes(), s.rank(), a, name, now.Unix())
	e.signedMu.Lock()
	defer e.signedMu.Unlock()
	if auth, ok := e.signed[k]; ok {
		return auth
	}
	auth, _, err := protocol.NewPass(s.key, a, s.rank(), name, now)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.signed == nil {
		e.signed = map[string]string{}
	}
	e.signed[k] = auth
	return auth
}

// numbers returns the serials a mailbox stands at in the store: its prekey's and
// its signer's rank, 0 for the identity. A client takes them from its clock,
// so a test reads them and never assumes one.
func (e *env) numbers(a protocol.Address) (prekey, cert uint64) {
	e.t.Helper()
	b, err := e.store.Mailbox(context.Background(), a)
	if err != nil || b == nil {
		e.t.Fatalf("the mailbox's record: %v", err)
	}
	return b.Prekey.Serial, b.Rank
}

// statement returns the prekey statement a mailbox stands at in the store, as
// a send names it.
func (e *env) statement(a protocol.Address) []byte {
	e.t.Helper()
	b, err := e.store.Mailbox(context.Background(), a)
	if err != nil || b == nil {
		e.t.Fatalf("the mailbox's record: %v", err)
	}
	return b.Statement
}

// mustMailbox is what the store holds of address a.
func mustMailbox(t *testing.T, e *env, a protocol.Address) *Mailbox {
	t.Helper()
	b, err := e.store.Mailbox(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// worker loads the signer of a client's mailbox: under a certificate its
// working key under its current certificate, and otherwise, where it
// has none, its identity.
func worker(t *testing.T, b *client.Mailbox) *signer {
	t.Helper()
	st, err := b.Status(t.Context())
	if err != nil || st.PrekeySerial == 0 {
		t.Fatalf("the mailbox's status: %+v, %v", st, err)
	}
	read := func(path string) []byte {
		t.Helper()
		v, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	key := func(path string) *mldsa.PrivateKey {
		t.Helper()
		k, err := protocol.ParseKey(read(path))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if st.CertificateSerial == 0 { // its identity signs
		return &signer{key: key(filepath.Join(b.Dir(), "identity"))}
	}
	id, err := protocol.ParseIdentity(read(filepath.Join(b.Dir(), "identity.doc")))
	if err != nil {
		t.Fatal(err)
	}
	stem := filepath.Join(b.Dir(), "keys", "work", strconv.FormatUint(st.CertificateSerial, 10))
	cert, err := protocol.CheckCertificateRecord(id, read(stem+".cert"), read(stem+".cert.sig"))
	if err != nil {
		t.Fatal(err)
	}
	return &signer{key: key(stem), cert: cert}
}

// pass is a new pass of a client's mailbox, as the mailbox would sign it now.
func (e *env) pass(b *client.Mailbox) string {
	e.t.Helper()
	return e.passFor(worker(e.t, b), b.Address(), e.name())
}

// raw is a mailbox built by hand, for requests the client would never make. Its
// identity signs its statements, until certified; from then on each statement
// is signed by a new working key under a certificate of the statement's
// serial. Certificates and statements are kept by the number they were made
// under.
type raw struct {
	e                 *env
	signer            *signer // the identity
	id                *protocol.Identity
	keys              map[uint64]*age.HybridIdentity
	stmt              map[uint64][]byte
	sig               map[uint64][]byte
	by                map[uint64]*signer // the signer of each statement, by its serial
	work              map[uint64]*signer // a working key under its certificate, by the certificate's serial
	underCertificates bool
}

func (e *env) raw() *raw {
	e.t.Helper()
	key := newKey(e.t)
	id, err := protocol.NewIdentity(key.PublicKey())
	if err != nil {
		e.t.Fatal(err)
	}
	return &raw{e: e, signer: &signer{key: key}, id: id, keys: map[uint64]*age.HybridIdentity{}, stmt: map[uint64][]byte{}, sig: map[uint64][]byte{},
		by: map[uint64]*signer{}, work: map[uint64]*signer{}}
}

func (r *raw) path(rest string) string { return "/v1/" + r.id.Address().String() + rest }

// certify makes a new working key and its certificate, of the given serial,
// running the server's maximum, and replaces any the mailbox holds at that
// serial.
func (r *raw) certify(serial uint64) *signer {
	r.e.t.Helper()
	return r.certifyFor(serial, DefaultLimits().MaxCertificateLifetime)
}

// certifyFor is certify, of a certificate running lifetime.
func (r *raw) certifyFor(serial uint64, lifetime time.Duration) *signer {
	r.e.t.Helper()
	work := newKey(r.e.t)
	cert, err := protocol.NewCertificate(r.id, r.signer.key, work.PublicKey(), serial, r.e.clock.Now(), lifetime)
	if err != nil {
		r.e.t.Fatal(err)
	}
	s := &signer{key: work, cert: cert}
	r.work[serial] = s
	return s
}

// certified signs every statement the mailbox makes after it under a
// certificate. It publishes nothing: a server takes a certificate above the
// revocation of certificates it holds, every one where it holds none.
func (r *raw) certified() *raw {
	r.underCertificates = true
	return r
}

// prekey makes statement serial, with a new key unless key is given: signed
// by the identity, or, once the mailbox is certified, by a new working key
// under a new certificate of the same serial.
func (r *raw) prekey(serial uint64, notAfter time.Time, key *age.HybridIdentity) {
	r.e.t.Helper()
	s := r.signer
	if r.underCertificates {
		s = r.certify(serial)
	}
	r.prekeyUnder(s, serial, notAfter, key)
}

// prekeyUnder makes statement serial, signed by s.
func (r *raw) prekeyUnder(s *signer, serial uint64, notAfter time.Time, key *age.HybridIdentity) {
	r.e.t.Helper()
	if s == nil {
		r.e.t.Fatalf("statement %d: no signer", serial)
	}
	if key == nil {
		key, _ = age.GenerateHybridIdentity()
	}
	r.keys[serial] = key
	p := &protocol.Prekey{Address: r.id.Address(), Rank: s.rank(), Serial: serial, Key: key.Recipient().String(), NotAfter: notAfter}
	r.stmt[serial], r.sig[serial], r.by[serial] = p.Statement(), s.sign(r.e.t, p.Statement()), s
}

func (r *raw) registration(serial uint64) protocol.RegisterRequest {
	cert, certSig := r.by[serial].certificate()
	return protocol.RegisterRequest{Identity: r.id.Document(), Prekey: r.stmt[serial], PrekeySignature: r.sig[serial], Certificate: cert, CertificateSignature: certSig}
}

func (r *raw) upload(serial uint64) protocol.PrekeyRequest {
	cert, certSig := r.by[serial].certificate()
	return protocol.PrekeyRequest{Prekey: r.stmt[serial], PrekeySignature: r.sig[serial], Certificate: cert, CertificateSignature: certSig}
}

// pass is a new pass by the signer of statement serial, or, where the
// mailbox made no statement of that serial, under its certificate of that
// serial.
func (r *raw) pass(serial uint64) string {
	r.e.t.Helper()
	s := r.by[serial]
	if s == nil {
		s = r.work[serial]
	}
	if s == nil {
		r.e.t.Fatalf("no statement and no certificate of serial %d", serial)
	}
	return r.e.passFor(s, r.id.Address(), r.e.name())
}

// sealed is a send of ciphertext to statement serial.
func (r *raw) sealed(serial uint64, ciphertext []byte) sealed {
	return sealedTo(r.stmt[serial], ciphertext)
}

// register registers the mailbox with a new prekey 1, valid for d.
func (r *raw) register(d time.Duration) *raw {
	r.e.t.Helper()
	return r.registerAt(1, d)
}

// registerAt registers the mailbox with a new prekey serial, valid for d.
func (r *raw) registerAt(serial uint64, d time.Duration) *raw {
	r.e.t.Helper()
	r.prekey(serial, r.e.clock.Now().Add(d), nil)
	r.e.want(r.e.do("PUT", r.path(""), r.registration(serial), r.pass(serial)), 201, "")
	steady(r.e.t, r.e.store, r.id.Address())
	return r
}

// registerCertified registers the mailbox with a new prekey 2, under a
// certificate of serial 2, valid for d, and signs every statement after it
// under a certificate. It returns the serial.
func (r *raw) registerCertified(d time.Duration) uint64 {
	r.e.t.Helper()
	r.certified().registerAt(2, d)
	return 2
}

// A signature is exactly protocol.SignatureSize bytes, an ML-DSA-87
// signature's (PROTOCOL.md §3.2), and is kept and served byte for byte as it
// was sent (§13). One a byte longer or a byte shorter is invalid_key at a
// registration and at a renewal. A pass is at most
// protocol.MaxPassAuthorization. A certificate statement not in its form, a
// line more or a CR in it, is refused for that though the identity signed
// it: a statement under one is invalid_key, and a pass naming its serial,
// never the mailbox's current certificate's, certificate_superseded.
func TestASignatureIsBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()

	r := e.raw().certified()
	r.prekey(2, now.Add(protocol.PrekeyLifetime), nil)
	if n := len(r.sig[2]); n != protocol.SignatureSize {
		t.Fatalf("a statement's signature is %d bytes, want %d", n, protocol.SignatureSize)
	}
	e.want(e.do("PUT", r.path(""), r.registration(2), r.pass(2)), 201, "")
	var got protocol.MailboxResponse
	if err := json.Unmarshal(e.do("GET", r.path(""), nil, "").body, &got); err != nil || !bytes.Equal(got.PrekeySignature, r.sig[2]) ||
		!bytes.Equal(got.Certificate, r.work[2].cert.Statement()) || !bytes.Equal(got.CertificateSignature, r.work[2].cert.Signature()) {
		t.Errorf("the signature and the certificate are not served as they were sent: %v", err)
	}

	for name, more := range map[string]func([]byte) []byte{
		"a byte more":  func(s []byte) []byte { return append(append([]byte{}, s...), 0) },
		"a byte fewer": func(s []byte) []byte { return append([]byte{}, s[:len(s)-1]...) },
	} {
		over := e.raw()
		over.prekey(1, now.Add(protocol.PrekeyLifetime), nil)
		pass := over.pass(1)
		over.sig[1] = more(over.sig[1])
		t.Logf("a registration, %s", name)
		e.want(e.do("PUT", over.path(""), over.registration(1), pass), 400, protocol.CodeInvalidKey)
		// A renewal is held to it too.
		r.prekey(3, now.Add(protocol.PrekeyLifetime), nil)
		r.sig[3] = more(r.sig[3])
		t.Logf("a renewal, %s", name)
		e.want(e.do("PUT", r.path("/prekey"), r.upload(3), r.pass(3)), 400, protocol.CodeInvalidKey)
	}

	for name, with := range map[string]func([]byte) []byte{
		"a line more": func(c []byte) []byte { return append(append([]byte{}, c...), "more\n"...) },
		"a CR":        func(c []byte) []byte { return bytes.Replace(c, []byte("\n"), []byte("\r\n"), 1) },
	} {
		s := r.certify(5)
		statement := with(s.cert.Statement())
		sig := r.signer.sign(t, statement)
		r.prekeyUnder(s, 4, now.Add(protocol.PrekeyLifetime), nil)
		up := r.upload(4)
		up.Certificate, up.CertificateSignature = statement, sig
		t.Logf("a certificate with %s", name)
		e.want(e.do("PUT", r.path("/prekey"), up, r.pass(4)), 400, protocol.CodeInvalidKey)
		e.wantNotCurrent(e.do("GET", r.path("/messages"), nil, r.pass(4)), 2)
	}

	e.want(e.do("GET", r.path("/messages"), nil, strings.Repeat("x", protocol.MaxPassAuthorization+1)), 401, protocol.CodeInvalidPass)
}

// A prekey that is no prekey's type, an X25519 recipient or one of a type
// nobody defines, is invalid_key at a registration and at a renewal (PROTOCOL.md
// §6, §11.7 step 6).
func TestAPrekeyOfAnotherTypeIsBadKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	x25519, _ := age.GenerateX25519Identity()
	unknown := strings.Split(string(clientFile(t, "testdata/vectors/prekey/unsupported-type.txt")), "\n")[4]
	for _, key := range []string{x25519.Recipient().String(), unknown} {
		other := func(r *raw, serial uint64) {
			s := r.certify(serial)
			p := &protocol.Prekey{Address: r.id.Address(), Rank: s.rank(), Serial: serial, Key: key, NotAfter: e.clock.Now().Add(protocol.PrekeyLifetime)}
			r.stmt[serial], r.sig[serial], r.by[serial] = p.Statement(), s.sign(t, p.Statement()), s
		}
		fresh := e.raw()
		other(fresh, 1)
		e.want(e.do("PUT", fresh.path(""), fresh.registration(1), fresh.pass(1)), 400, protocol.CodeInvalidKey)
		r := e.raw().register(protocol.PrekeyLifetime)
		other(r, 2)
		e.want(e.do("PUT", r.path("/prekey"), r.upload(2), r.pass(2)), 400, protocol.CodeInvalidKey)
	}
}

func TestRegistration(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	r := e.raw()
	r.prekey(1, now.Add(protocol.MaxPrekeyLifetime), nil)
	reg, pass := r.registration(1), r.pass(1)

	e.wantNoRoute(e.do("PUT", "/v1/nope", reg, pass))
	e.want(e.do("PUT", r.path(""), []byte(`{"identity":"","prekey":"","prekey_signature":"","extra":1}`), pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("PUT", r.path(""), []byte(`{"identity":"","prekey":""}`), pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("PUT", r.path(""), []byte(`{"identity":"","prekey":"","prekey_signature":null}`), pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("PUT", r.path(""), []byte(`{"identity":"not base64!","prekey":"","prekey_signature":""}`), pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("PUT", r.path(""), []byte(`not json`), pass), 400, protocol.CodeInvalidRequest)
	// A body is read as every reader reads JSON (PROTOCOL.md §3.3): names
	// exactly, none twice, one value, and each byte field in its one
	// encoding.
	rj, _ := json.Marshal(reg)
	for name, body := range map[string][]byte{
		"a name in another case": bytes.Replace(rj, []byte(`"identity"`), []byte(`"IDENTITY"`), 1),
		"a long s for an s":      bytes.Replace(rj, []byte(`"prekey_signature"`), []byte(`"prekey_\u017fignature"`), 1),
		"a name twice":           bytes.Replace(rj, []byte(`{`), []byte(`{"identity":"",`), 1),
		"a bracket after it":     append(append([]byte{}, rj...), ']'),
		"a brace after it":       append(append([]byte{}, rj...), '}'),
		"a byte-order mark":      append([]byte("\xef\xbb\xbf"), rj...),
		"NaN beside it":          bytes.Replace(rj, []byte(`{`), []byte(`{"x":NaN,`), 1),
	} {
		if got := e.do("PUT", r.path(""), body, pass); got.status != 400 || got.code() != protocol.CodeInvalidRequest {
			t.Errorf("%s: %d %s, want 400 %s", name, got.status, got.code(), protocol.CodeInvalidRequest)
		}
	}
	for name, body := range map[string][]byte{
		"base64 with no padding": bytes.Replace(rj, []byte(`="`), []byte(`"`), 1),
		"base64 wrapped":         bytes.Replace(rj, []byte(`","prekey"`), []byte(`\n","prekey"`), 1),
		"its unused bits set":    unusedBitsSet(t, rj),
	} {
		if got := e.do("PUT", r.path(""), body, pass); got.status != 400 || got.code() != protocol.CodeInvalidRequest || got.problem().Member == "" {
			t.Errorf("%s: %d %s naming %q, want 400 %s naming the member", name, got.status, got.code(), got.problem().Member, protocol.CodeInvalidRequest)
		}
	}

	other := e.raw()
	e.want(e.do("PUT", other.path(""), reg, pass), 400, protocol.CodeIdentityMismatch)

	// A document that hashes to its address but breaks its form.
	after := append(r.id.Document(), 0)
	h := protocol.AddressOf(after)
	e.want(e.do("PUT", "/v1/"+h.String(), protocol.RegisterRequest{Identity: after, Prekey: reg.Prekey, PrekeySignature: reg.PrekeySignature}, pass), 400, protocol.CodeIdentityMismatch)

	// A certificate with no identity's signature beside it, or the signature
	// with no certificate, is a body missing a member (PROTOCOL.md §11.7
	// step 2), whichever signer the statement names.
	c := r.certify(7)
	for member, req := range map[string]protocol.RegisterRequest{
		"certificate_signature": {Identity: reg.Identity, Prekey: reg.Prekey, PrekeySignature: reg.PrekeySignature, Certificate: c.cert.Statement()},
		"certificate":           {Identity: reg.Identity, Prekey: reg.Prekey, PrekeySignature: reg.PrekeySignature, CertificateSignature: c.cert.Signature()},
	} {
		got := e.do("PUT", r.path(""), req, pass)
		if got.status != 400 || got.code() != protocol.CodeInvalidRequest || got.problem().Member != member {
			t.Errorf("no %s: %d %s naming %q", member, got.status, got.code(), got.problem().Member)
		}
	}

	// A prekey statement signed by another identity; one of rank 0 with a
	// certificate beside it; one of a certificate's rank with none beside it;
	// one under a certificate of the identity's own key, the identity's
	// signature dressed as a working key's (PROTOCOL.md §7); one a working key
	// signed with no certificate; one valid for too long; one expired.
	other.prekey(1, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path(""), protocol.RegisterRequest{Identity: reg.Identity, Prekey: reg.Prekey, PrekeySignature: other.sig[1]}, pass), 400, protocol.CodeInvalidKey)
	beside := reg
	beside.Certificate, beside.CertificateSignature = c.cert.Statement(), c.cert.Signature()
	e.want(e.do("PUT", r.path(""), beside, pass), 400, protocol.CodeInvalidKey)
	r.prekeyUnder(c, 8, now.Add(protocol.MaxPrekeyLifetime), nil)
	alone := r.registration(8)
	alone.Certificate, alone.CertificateSignature = nil, nil
	e.want(e.do("PUT", r.path(""), alone, r.pass(8)), 400, protocol.CodeInvalidKey)
	ofItself, err := protocol.NewCertificateStatement(r.id.Address(), r.signer.key.PublicKey(), 7, now, time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	p7 := &protocol.Prekey{Address: r.id.Address(), Rank: 7, Serial: 1, Key: r.keys[1].Recipient().String(), NotAfter: now.Add(time.Hour)}
	e.want(e.do("PUT", r.path(""), protocol.RegisterRequest{Identity: reg.Identity, Prekey: p7.Statement(), PrekeySignature: r.signer.sign(t, p7.Statement()),
		Certificate: ofItself, CertificateSignature: r.signer.sign(t, ofItself)}, pass), 400, protocol.CodeInvalidKey)
	bare := &signer{key: newKey(t)}
	e.want(e.do("PUT", r.path(""), protocol.RegisterRequest{Identity: reg.Identity, Prekey: reg.Prekey, PrekeySignature: bare.sign(t, reg.Prekey)}, pass), 400, protocol.CodeInvalidKey)
	long := e.raw()
	long.prekey(1, now.Add(protocol.MaxPrekeyLifetime+time.Second), nil)
	e.want(e.do("PUT", long.path(""), long.registration(1), long.pass(1)), 400, protocol.CodeInvalidValidityPeriod)
	expired := e.raw()
	expired.prekey(1, now, nil)
	e.want(e.do("PUT", expired.path(""), expired.registration(1), expired.pass(1)), 400, protocol.CodeInvalidValidityPeriod)

	// The pass: there must be one, this mailbox's, for this server, not run out,
	// and under the certificate the statement is signed under. A statement
	// that leaked registers nothing for whoever found it.
	e.want(e.do("PUT", r.path(""), reg, ""), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path(""), reg, "Bearer drt1_abc"), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path(""), reg, other.pass(1)), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path(""), reg, e.passFor(r.by[1], r.id.Address(), "another.example")), 401, protocol.CodeInvalidPass)
	e.wantNotCurrent(e.do("PUT", r.path(""), reg, e.passFor(r.certify(2), r.id.Address(), e.name())), 0)
	e.clock.Add(-protocol.PassLifetime)
	ranOut := r.pass(1)
	e.clock.Add(protocol.PassLifetime)
	e.want(e.do("PUT", r.path(""), reg, ranOut), 401, protocol.CodePassExpired)
	e.clock.Add(protocol.MaxPassLifetime)
	tooFar := r.pass(1)
	e.clock.Add(-protocol.MaxPassLifetime)
	e.want(e.do("PUT", r.path(""), reg, tooFar), 401, protocol.CodePassExpired)
	if _, err := e.store.Mailbox(context.Background(), r.id.Address()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused registration left a mailbox: %v", err)
	}

	// Registered: 201, then an identical retry is 200, and anything else is
	// 409 mailbox_already_exists. Neither answer carries anything.
	first := e.do("PUT", r.path(""), reg, pass)
	e.want(first, 201, "")
	again := e.do("PUT", r.path(""), reg, pass)
	e.want(again, 200, "")
	for _, rep := range []reply{first, again} {
		if string(bytes.TrimSpace(rep.body)) != "{}" {
			t.Fatalf("a registration answered %s", rep.body)
		}
	}
	e.want(e.do("PUT", r.path(""), reg, ""), 401, protocol.CodeInvalidPass) // a retry needs its pass too
	r2 := e.raw()
	r2.signer, r2.id = r.signer, r.id
	r2.prekey(1, now.Add(protocol.MaxPrekeyLifetime), nil)
	e.want(e.do("PUT", r.path(""), r2.registration(1), r2.pass(1)), 409, protocol.CodeMailboxAlreadyExists)

	// In use at once: it takes messages, and its owner's calls are served.
	a := e.mailbox()
	if _, err := a.Send(context.Background(), r.id.Address(), "at once"); err != nil {
		t.Fatalf("send to a mailbox just registered: %v", err)
	}
	list := e.do("GET", r.path("/messages"), nil, pass)
	e.want(list, 200, "")
	if !bytes.Contains(list.body, []byte(`"total_count":1`)) {
		t.Fatalf("the new mailbox's list: %s", list.body)
	}

	// The registration limit, per IP.
	l := relaxed()
	l.RegistrationsPerHour = 1
	e2 := newEnv(t, l)
	e2.raw().register(time.Hour)
	y := e2.raw()
	y.prekey(1, now.Add(time.Hour), nil)
	rl := e2.do("PUT", y.path(""), y.registration(1), y.pass(1))
	e2.want(rl, 429, protocol.CodeRateLimited)
	if rl.header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
}

// A registration of a registered mailbox, or of a revoked address, is answered
// from what is held of it before anything below is checked (PROTOCOL.md §11.7
// step 5), whether this process's memory holds the mailbox or it reads the
// record, under the count of registrations (dromas-dev/dromas-server#94):
// another statement is 409 whatever pass it carries and however it is
// signed, the mailbox's current statement under its revoked current certificate
// is certificate_revoked with no pass read, and a revoked address is 410.
// Control: an address with no mailbox has its statement and its pass read.
func TestARegistrationOfARegisteredMailboxIsAnsweredFromItsRecordFirst(t *testing.T) {
	t.Parallel()
	for name, with := range map[string][]func(*Config){
		"a mailbox this process holds":         nil,
		"a mailbox this process does not hold": {func(c *Config) { c.Store = unknownStore{c.Store} }},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, relaxed(), with...)
			c := e.raw()
			c.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
			c.certify(1)
			e.want(e.do("PUT", c.path(""), c.registration(5), e.passFor(c.work[1], c.id.Address(), e.name())), 401, protocol.CodeCertificateSuperseded)
			bad := c.registration(5)
			bad.PrekeySignature = c.sig[1]
			e.want(e.do("PUT", c.path(""), bad, c.pass(5)), 400, protocol.CodeInvalidKey)

			r := at3(e)
			r.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
			for what, pass := range map[string]string{"no pass": "", "a pass under certificate 2": r.pass(2), "a pass under its certificate": r.pass(5)} {
				if got := e.do("PUT", r.path(""), r.registration(5), pass); got.status != 409 || got.code() != protocol.CodeMailboxAlreadyExists {
					t.Errorf("another statement, %s: %d %s, want 409 mailbox_already_exists", what, got.status, got.body)
				}
			}
			bad = r.registration(5)
			bad.PrekeySignature = r.sig[3]
			r.prekey(6, e.clock.Now(), nil) // expired as it is made
			for what, req := range map[string]protocol.RegisterRequest{"whose signature does not verify": bad, "that has expired": r.registration(6)} {
				if got := e.do("PUT", r.path(""), req, r.pass(5)); got.status != 409 || got.code() != protocol.CodeMailboxAlreadyExists {
					t.Errorf("a statement %s: %d %s, want 409 mailbox_already_exists", what, got.status, got.body)
				}
			}

			e.want(e.do("PUT", r.path("/revocation"), r.certs(3), ""), 200, "")
			e.want(e.do("PUT", r.path(""), r.registration(3), ""), 401, protocol.CodeCertificateRevoked)
			rev, err := protocol.SignRevocation(r.signer.key, r.id.Address())
			if err != nil {
				t.Fatal(err)
			}
			e.want(e.do("PUT", r.path("/revocation"), protocol.Revocations{Identity: r.id.Document(), Revocation: rev}, ""), 201, "")
			e.want(e.do("PUT", r.path(""), bad, r.pass(5)), 410, protocol.CodeMailboxRevoked)
		})
	}
}

// mailboxReads counts the reads of address a's record.
type mailboxReads struct {
	Store
	a protocol.Address
	n atomic.Int32
}

func (s *mailboxReads) Mailbox(ctx context.Context, a protocol.Address) (*Mailbox, error) {
	if a == s.a {
		s.n.Add(1)
	}
	return s.Store.Mailbox(ctx, a)
}

// readOnce is an env with limits l whose memory holds no mailbox, and a call of
// it that wants a registration answered with status and code, and its
// address read once.
func readOnce(t *testing.T, l Limits) (*env, func(what string, r *raw, req protocol.RegisterRequest, pass string, status int, code protocol.Code)) {
	t.Helper()
	reads := &mailboxReads{}
	e := newEnv(t, l, func(c *Config) { reads.Store, c.Store = c.Store, unknownStore{reads} })
	return e, func(what string, r *raw, req protocol.RegisterRequest, pass string, status int, code protocol.Code) {
		t.Helper()
		reads.a = r.id.Address()
		reads.n.Store(0)
		e.want(e.do("PUT", r.path(""), req, pass), status, code)
		if n := reads.n.Load(); n != 1 {
			t.Errorf("%s: %d reads of its address, want 1", what, n)
		}
	}
}

// A registration that memory cannot answer reads what is kept of its address
// once, under the registrations it would spend, reserved before the read, and
// no more: one that makes a mailbox, one of an address whose identity revoked
// certificates before it had a mailbox, and one answered from a registered mailbox's
// record (register; dromas-dev/dromas-server#94,
// dromas-dev/dromas-client#410).
func TestARegistrationReadsItsAddressOnce(t *testing.T) {
	t.Parallel()
	e, once := readOnce(t, relaxed())
	r := e.raw()
	r.prekey(1, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("a new mailbox", r, r.registration(1), r.pass(1), 201, "")
	once("a registered mailbox, its statement again", r, r.registration(1), r.pass(1), 200, "")
	r.prekey(2, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("a registered mailbox, another statement", r, r.registration(2), r.pass(2), 409, protocol.CodeMailboxAlreadyExists)

	m := e.raw()
	e.want(e.do("PUT", m.path("/revocation"), m.certs(2), ""), 200, "")
	m.prekey(5, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("an address whose identity revoked certificates", m, m.registration(5), m.pass(5), 201, "")
}

// So it is where its address's registrations are spent, when the read is a
// lookup's, under a miss (register; dromas-dev/dromas-client#450 item 3):
// the mailbox's identical retry, another statement, and a registration of a new
// address, refused for the registrations, each read the address once.
func TestARegistrationReadsItsAddressOnceWithItsRegistrationsSpent(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.RegistrationsPerHour = 1
	e, once := readOnce(t, l)
	r := e.raw()
	r.prekey(1, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("a new mailbox, the address's one registration", r, r.registration(1), r.pass(1), 201, "")
	once("a registered mailbox, its statement again", r, r.registration(1), r.pass(1), 200, "")
	r.prekey(2, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("a registered mailbox, another statement", r, r.registration(2), r.pass(2), 409, protocol.CodeMailboxAlreadyExists)
	n := e.raw()
	n.prekey(1, e.clock.Now().Add(protocol.MaxPrekeyLifetime), nil)
	once("a new address", n, n.registration(1), n.pass(1), 429, protocol.CodeRateLimited)
}

func TestOwnerCalls(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	pass := r.pass(1)

	e.want(e.do("GET", r.path("/messages"), nil, ""), 401, protocol.CodeInvalidPass)
	e.want(e.do("GET", r.path("/messages"), nil, "Bearer "+strings.Repeat("a", 50)), 401, protocol.CodeInvalidPass)
	// One character of the signature changed, in a pass not yet shown and in
	// one the server has already taken.
	flip := func(p string) string {
		i := strings.Index(p, `signature="`) + 200
		c := "A"
		if p[i] == 'A' {
			c = "B"
		}
		return p[:i] + c + p[i+1:]
	}
	e.want(e.do("GET", r.path("/messages"), nil, flip(pass)), 401, protocol.CodeInvalidPass)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
	e.want(e.do("GET", r.path("/messages"), nil, flip(pass)), 401, protocol.CodeInvalidPass)
	// Another mailbox's pass is not this mailbox's, and neither is this mailbox's pass
	// made for another server.
	o := e.raw().register(time.Hour)
	e.want(e.do("GET", r.path("/messages"), nil, o.pass(1)), 401, protocol.CodeInvalidPass)
	e.want(e.do("GET", r.path("/messages"), nil, e.passFor(r.by[1], r.id.Address(), "another.example")), 401, protocol.CodeInvalidPass)
	// A working key the identity certified, which the server never saw a
	// prekey under, is not the mailbox's current one.
	e.want(e.do("GET", r.path("/messages"), nil, e.passFor(r.certify(2), r.id.Address(), e.name())), 401, protocol.CodeCertificateSuperseded)

	empty := e.do("GET", r.path("/messages"), nil, pass)
	e.want(empty, 200, "")
	if want, _ := jsonBytes(protocol.MessageList{Messages: []protocol.MessageInfo{}}); !bytes.Equal(empty.body, want) || empty.header.Get("Retry-After") != "60" {
		t.Fatalf("empty list %s", empty.body)
	}
	e.want(e.do("GET", r.path("/messages?cursor=zzz"), nil, pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("GET", r.path("/messages?limit=5"), nil, pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("GET", r.path("/messages/"+strings.Repeat("a", 64)), nil, pass), 404, protocol.CodeMessageNotFound)
	e.want(e.do("DELETE", r.path("/messages/"+strings.Repeat("a", 64)), nil, pass), 404, protocol.CodeMessageNotFound)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+r.path("/token"), nil)
	req.Header.Set("Authorization", pass)
	if resp, err := http.DefaultClient.Do(req); err != nil || (resp.StatusCode != 404 && resp.StatusCode != 405) {
		t.Fatalf("POST …/token is still a route: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	// A pass is taken until it runs out, and not a second longer, whether or
	// not the server has taken it before; then the mailbox signs another.
	e.clock.Add(protocol.PassLifetime - time.Second)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
	e.clock.Add(time.Second)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 401, protocol.CodePassExpired)
	pass = r.pass(1)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
	// One that runs out more than protocol.MaxPassLifetime ahead is refused
	// as one run out is.
	e.clock.Add(protocol.MaxPassLifetime - protocol.PassLifetime + time.Second)
	ahead := r.pass(1)
	e.clock.Add(-(protocol.MaxPassLifetime - protocol.PassLifetime + time.Second))
	e.want(e.do("GET", r.path("/messages"), nil, ahead), 401, protocol.CodePassExpired)
	e.clock.Add(time.Second)
	e.want(e.do("GET", r.path("/messages"), nil, ahead), 200, "")
}

// An address in a path is "d_" and 77 characters of lowercase base32,
// compared exactly: a first segment that begins with a letter and "_" is in
// an address's place, and any other text there is no address, on every route
// that names one, whoever calls, the address with a letter in capitals among
// them (PROTOCOL.md §4.2, §11.2). A first segment that does not begin with a
// letter and "_" names no route: the plain 404, whoever calls.
func TestAnAddressInAPathIsInItsOneForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	pass := r.pass(1)
	own := r.id.Address().String()
	other := "/v1/D_" + own[2:]
	for _, path := range []string{"/v1/e_" + own[2:], other, "/v1/" + own[:10] + "+" + own[11:], "/v1/" + own + "=", "/v1/" + own[:78], "/v1/" + own[:40] + "1" + own[41:]} {
		e.want(e.do("GET", path, nil, ""), 400, protocol.CodeInvalidAddress)
	}
	for _, c := range []struct{ method, path, pass string }{
		{"GET", other + "/messages", pass},
		{"GET", other + "/messages/" + strings.Repeat("a", 64), pass},
		{"DELETE", other + "/messages/" + strings.Repeat("a", 64), pass},
		{"GET", other + "/acl", pass},
		{"DELETE", other + "/account", pass},
	} {
		e.want(e.do(c.method, c.path, nil, c.pass), 400, protocol.CodeInvalidAddress)
	}
	e.want(e.do("PUT", other+"/prekey", r.upload(1), pass), 400, protocol.CodeInvalidAddress)
	for _, path := range []string{"/v1/" + own[1:], "/v1/0" + own[1:], "/v1/dd" + own[2:], "/v1/d"} {
		e.wantNoRoute(e.do("GET", path, nil, ""))
		e.wantNoRoute(e.do("GET", path+"/messages", nil, pass))
		e.wantNoRoute(e.do("PUT", path+"/prekey", r.upload(1), pass))
	}
	i := 2 + strings.IndexAny(own[2:], "abcdefghijklmnopqrstuvwxyz") // one letter in capitals
	e.want(e.do("GET", "/v1/"+own[:i]+strings.ToUpper(own[i:i+1])+own[i+1:], nil, ""), 400, protocol.CodeInvalidAddress)
	e.want(e.do("GET", r.path(""), nil, ""), 200, "")
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
}

// A query parameter a call does not take, and one given twice, is refused
// as a member a body should not hold is: 400 invalid_request, naming it in
// member (PROTOCOL.md §11.2): a list's cursor among them, which a list does
// not take. The send's own parameters are TestSendPipeline's.
func TestAQueryHoldsOnlyTheCallsParameters(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	pass := r.pass(1)
	id := strings.Repeat("a", 64)
	for _, c := range []struct {
		method, path string
		body         any
		pass, member string
	}{
		{"GET", r.path("/messages?limit=5"), nil, pass, "limit"},
		{"GET", r.path("/messages?cursor=x"), nil, pass, "cursor"},
		{"GET", r.path("/messages?wait=5&wait=5"), nil, pass, "wait"},
		{"GET", r.path("?x=1"), nil, "", "x"},
		{"GET", r.path("?prekey_serial=1"), nil, pass, "prekey_serial"},
		{"PUT", r.path("/prekey?x"), r.upload(1), pass, "x"},
		{"GET", r.path("/acl?x=1"), nil, pass, "x"},
		{"GET", r.path("/messages/" + id + "?x=1"), nil, pass, "x"},
		{"DELETE", r.path("/messages/" + id + "?x=1"), nil, pass, "x"},
	} {
		got := e.do(c.method, c.path, c.body, c.pass)
		var p protocol.Problem
		_ = json.Unmarshal(got.body, &p)
		if got.status != 400 || p.Code != protocol.CodeInvalidRequest || p.Member != c.member || !strings.Contains(p.Detail, c.member) {
			t.Errorf("%s %s: %d %s, member %q; want 400 %s naming %s", c.method, c.path, got.status, p.Code, p.Member, protocol.CodeInvalidRequest, c.member)
		}
	}
	// A query that does not parse names nothing.
	e.want(e.do("GET", r.path("/messages?%zz"), nil, pass), 400, protocol.CodeInvalidRequest)
	e.want(e.do("GET", r.path("/messages"), nil, pass), 200, "")
}

// A list's query is read before its pass (PROTOCOL.md §11.11): a parameter
// it does not take, a cursor among them, is 400 naming it, with a pass or
// none.
func TestAListsQueryIsReadBeforeThePass(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	for _, q := range []string{"cursor", "limit"} {
		for _, pass := range []string{"", r.pass(1)} {
			got := e.do("GET", r.path("/messages?"+q+"=x"), nil, pass)
			if got.status != 400 || got.code() != protocol.CodeInvalidRequest || got.problem().Member != q {
				t.Errorf("%s, pass %v: %d %s, member %q; want 400 invalid_request naming %s", q, pass != "", got.status, got.code(), got.problem().Member, q)
			}
		}
	}
}

// A call with two Authorization lines carries no pass, whatever each holds:
// which of them is the pass is not the server's to choose. It is refused as
// a call that carries no pass is. The read of a mailbox reads none, so it is
// answered with two as with none (dromas-dev/dromas-client#352).
func TestTwoAuthorizationLinesAreNoPass(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	a, b := e.mailbox(), e.mailbox()
	pass := e.pass(b)
	twice := func(method, path string, body []byte, lines ...string) reply {
		t.Helper()
		req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
		for _, l := range lines {
			req.Header.Add("Authorization", l)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return reply{status: resp.StatusCode, header: resp.Header, body: got}
	}
	messages := "/v1/" + b.Address().String() + "/messages"
	e.want(e.do("GET", messages, nil, pass), 200, "") // taken, and remembered
	for _, lines := range [][]string{{pass, pass}, {pass, "x"}, {"x", pass}, {pass, ""}} {
		got := twice("GET", messages, nil, lines...)
		e.want(got, 401, protocol.CodeInvalidPass)
		if got.header.Get("WWW-Authenticate") != protocol.PassScheme {
			t.Errorf("WWW-Authenticate %q", got.header.Get("WWW-Authenticate"))
		}
	}
	seal := e.sealTo(b)
	e.want(twice("POST", messages+"?"+seal.Encode(), seal.ciphertext, e.pass(a), e.pass(a)), 401, protocol.CodeInvalidPass)
	e.want(twice("GET", "/v1/"+b.Address().String(), nil, e.pass(a), e.pass(a)), 200, "")
	e.want(e.do("POST", messages, seal, e.pass(a)), 201, "")
	e.want(e.do("GET", messages, nil, pass), 200, "")
}

// A pass is made for one server, by the name the mailbox calls it. A server
// takes one only on a request that calls it by a name of its own: the name
// is not sent with the pass, so checked against whatever name a request
// gives, a pass made for another server would pass here.
func TestAPassIsForOneServer(t *testing.T) {
	t.Parallel()
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	e := &env{t: t, clock: clk, store: NewMemStore(clk.Now)}
	e.srv = httptest.NewServer(apitest.Handler(t, New(Config{Store: e.store, Limits: relaxed(), Now: clk.Now, Names: []string{"mail.example", "mail.example:8443"}}).Handler()))
	t.Cleanup(e.srv.Close)
	r := e.raw()
	r.prekey(1, clk.Now().Add(time.Hour), nil)
	ours := e.passFor(r.by[1], r.id.Address(), "mail.example")
	theirs := e.passFor(r.by[1], r.id.Address(), "another.example")

	// Called by a name that is not its own, the server takes no pass: not
	// one made for that name, and not one made for its own.
	e.want(e.doAs("another.example", "PUT", r.path(""), r.registration(1), theirs), 401, protocol.CodeInvalidPass)
	e.want(e.doAs("another.example", "PUT", r.path(""), r.registration(1), ours), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path(""), r.registration(1), e.passFor(r.by[1], r.id.Address(), e.name())), 401, protocol.CodeInvalidPass)
	// Called by its own name: the pass made for that name, and no other.
	e.want(e.doAs("mail.example", "PUT", r.path(""), r.registration(1), theirs), 401, protocol.CodeInvalidPass)
	e.want(e.doAs("mail.example", "PUT", r.path(""), r.registration(1), ours), 201, "")
	e.want(e.doAs("MAIL.example", "GET", r.path("/messages"), nil, ours), 200, "")
	e.want(e.doAs("mail.example:8443", "GET", r.path("/messages"), nil, e.passFor(r.by[1], r.id.Address(), "mail.example:8443")), 200, "")
	e.want(e.doAs("mail.example", "GET", r.path("/messages"), nil, theirs), 401, protocol.CodeInvalidPass)
	// A pass the server has taken is taken again only as that pass: the
	// same mailbox's pass for another server stays refused.
	e.want(e.doAs("mail.example", "GET", r.path("/messages"), nil, ours), 200, "")
	e.want(e.doAs("another.example", "GET", r.path("/messages"), nil, theirs), 401, protocol.CodeInvalidPass)
}

// The server writes the Host a request names as a server name, as a client
// writes it in its pass (PROTOCOL.md §8): its port as a number, and none at all
// for 443 or 80, whichever scheme the client called it by, which TLS ending in
// front of the server hides. So a mailbox whose URL is https://mail.example:443
// signs its pass for mail.example, and its call names mail.example:443. Each
// pass here is a new one, a second later: one the server has taken is taken
// again without its name being read.
func TestTheServerReadsItsHostAsAServerName(t *testing.T) {
	t.Parallel()
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	e := &env{t: t, clock: clk, store: NewMemStore(clk.Now)}
	e.srv = httptest.NewServer(apitest.Handler(t, New(Config{Store: e.store, Limits: relaxed(), Now: clk.Now, Names: []string{"mail.example", "mail.example:8443"}}).Handler()))
	t.Cleanup(e.srv.Close)
	r := e.raw()
	r.prekey(1, clk.Now().Add(time.Hour), nil)
	pass := func(name string) string {
		clk.Add(time.Second)
		return e.passFor(r.by[1], r.id.Address(), name)
	}
	// A pass that names port 443 or 80 is for no server: no client makes one,
	// and the name the server writes leaves the port out.
	carrying := func(name string) string {
		clk.Add(time.Second)
		notAfter := clk.Now().Add(protocol.PassLifetime)
		sig := r.by[1].sign(t, protocol.PassStatement(r.id.Address(), 0, name, notAfter))
		return fmt.Sprintf(`%s address="%s", rank="0", not_after="%s", signature="%s"`, protocol.PassScheme, r.id.Address(), notAfter.UTC().Format(protocol.TimeLayout), base64.StdEncoding.EncodeToString(sig))
	}
	e.want(e.doAs("mail.example:443", "PUT", r.path(""), r.registration(1), carrying("mail.example:443")), 401, protocol.CodeInvalidPass)
	e.want(e.doAs("mail.example:443", "PUT", r.path(""), r.registration(1), pass("mail.example")), 201, "")
	for host, name := range map[string]string{
		"mail.example:80":    "mail.example",
		"MAIL.example:0443":  "mail.example",
		"mail.example:08443": "mail.example:8443",
	} {
		e.want(e.doAs(host, "GET", r.path("/messages"), nil, pass(name)), 200, "")
	}
	// A port that is no default stays, and must be the pass's.
	e.want(e.doAs("mail.example:8443", "GET", r.path("/messages"), nil, pass("mail.example")), 401, protocol.CodeInvalidPass)
	e.want(e.doAs("mail.example:80", "GET", r.path("/messages"), nil, carrying("mail.example:80")), 401, protocol.CodeInvalidPass)
}

// A statement names its signer's rank, and any other makes it invalid
// (PROTOCOL.md §5.2, §6), at a registration and at a renewal: a statement
// whose rank is not the serial of the certificate beside it, signed by that
// certificate's working key, verifies under that key, and its rank line is
// what refuses it.
func TestAStatementNamesItsSignersRank(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	r := e.raw()
	addr := r.id.Address()
	work := newKey(t)
	under := func(serial uint64) *signer {
		cert, err := protocol.NewCertificate(r.id, r.signer.key, work.PublicKey(), serial, e.clock.Now(), DefaultLimits().MaxCertificateLifetime)
		if err != nil {
			t.Fatal(err)
		}
		return &signer{key: work, cert: cert}
	}
	first, later := under(1000), under(2000)
	statement := func(rank, serial uint64) *protocol.Prekey {
		key, _ := age.GenerateHybridIdentity()
		return &protocol.Prekey{Address: addr, Rank: rank, Serial: serial, Key: key.Recipient().String(), NotAfter: e.clock.Now().Add(time.Hour)}
	}
	register := func(p *protocol.Prekey, by *signer) reply {
		cert, certSig := by.certificate()
		return e.do("PUT", r.path(""), protocol.RegisterRequest{Identity: r.id.Document(), Prekey: p.Statement(), PrekeySignature: by.sign(t, p.Statement()),
			Certificate: cert, CertificateSignature: certSig}, e.passFor(r.signer, addr, e.name()))
	}
	for _, c := range []struct {
		what string
		rank uint64
		by   *signer
	}{
		{"the identity, naming a certificate's rank", 1000, r.signer},
		{"a certificate, naming 0", 0, first},
		{"a certificate, naming a higher rank", 1001, first},
		{"a certificate, naming a lower rank", 999, first},
	} {
		if got := register(statement(c.rank, 1), c.by); got.status != http.StatusBadRequest || got.problem().Code != protocol.CodeInvalidKey {
			t.Errorf("%s: %d %s", c.what, got.status, got.body)
		}
	}
	old := statement(1000, 1)
	e.want(register(old, first), http.StatusCreated, "")
	upload := func(p *protocol.Prekey, by *signer) reply {
		cert, certSig := by.certificate()
		return e.do("PUT", r.path("/prekey"), protocol.PrekeyRequest{Prekey: p.Statement(), PrekeySignature: by.sign(t, p.Statement()),
			Certificate: cert, CertificateSignature: certSig}, e.passFor(r.signer, addr, e.name()))
	}
	e.want(upload(statement(1500, 1), later), http.StatusBadRequest, protocol.CodeInvalidKey)
	e.want(upload(statement(2000, 1), later), http.StatusOK, "")
}

func TestPrekeyRenewal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	now := e.clock.Now()
	r := e.raw().register(protocol.MaxPrekeyLifetime)
	put := func(serial, by uint64) reply {
		return e.do("PUT", r.path("/prekey"), r.upload(serial), r.pass(by))
	}
	poll := func(pass string) reply { return e.do("GET", r.path("/messages"), nil, pass) }
	identityPass := func() string { return e.passFor(r.signer, r.id.Address(), e.name()) }

	unknown := e.raw()
	unknown.prekey(2, now.Add(time.Hour), nil)
	e.want(e.do("PUT", unknown.path("/prekey"), unknown.upload(2), unknown.pass(2)), 404, protocol.CodeMailboxNotFound)

	// The identity signs the mailbox's statements to begin with.
	e.want(put(1, 1), 200, "") // an identical retry of the current statement
	// An identical retry is judged by its statement's bytes, whatever its
	// signature (PROTOCOL.md §2.3), and the record keeps the one it stored.
	resigned := r.upload(1)
	resigned.PrekeySignature = r.signer.sign(t, resigned.Prekey)
	e.want(e.do("PUT", r.path("/prekey"), resigned, r.pass(1)), 200, "")
	if b := mustMailbox(t, e, r.id.Address()); !bytes.Equal(b.Signature, r.sig[1]) {
		t.Error("an identical retry with another signature replaced the stored one")
	}
	// A certificate with no identity's signature beside it is a body missing
	// a member (PROTOCOL.md §11.9, §11.7 step 2).
	half := r.upload(1)
	half.Certificate = r.certify(8).cert.Statement()
	if got := e.do("PUT", r.path("/prekey"), half, r.pass(1)); got.status != 400 || got.code() != protocol.CodeInvalidRequest || got.problem().Member != "certificate_signature" {
		t.Errorf("a renewal with no certificate_signature: %d %s naming %q", got.status, got.code(), got.problem().Member)
	}
	r.prekey(2, now.Add(time.Hour), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), ""), 401, protocol.CodeInvalidPass)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(2), unknown.pass(2)), 401, protocol.CodeInvalidPass)
	e.want(put(2, 2), 200, "")
	r.prekey(1, now.Add(2*time.Hour), nil)
	e.want(put(1, 1), 409, protocol.CodeSerialTooLow) // under the same signer the serial must rise
	// While the identity signs the current statement, a pass under a
	// certificate is not current, and the refusal names no certificate.
	e.wantNotCurrent(poll(e.passFor(r.certify(9), r.id.Address(), e.name())), 0)
	e.want(poll(identityPass()), 200, "")

	// A certificate passes the identity's statement at any prekey serial,
	// with no revocation of certificates held: the mailbox's first.
	r.certified()
	r.prekeyUnder(r.certify(2), 1, now.Add(time.Hour), nil)
	e.want(put(1, 1), 200, "")
	old := r.pass(1)
	e.want(poll(old), 200, "")
	// The identity's pass is still taken; its statement now stands below the
	// certificate's, and is refused, naming the certificate it must pass.
	e.want(poll(identityPass()), 200, "")
	r.prekeyUnder(r.signer, 3, now.Add(time.Hour), nil)
	e.wantNotCurrent(put(3, 3), 2)

	// A statement under the next certificate, with a pass under the
	// mailbox's current certificate and not its own.
	r.prekeyUnder(r.certify(3), 2, now.Add(time.Hour), nil)
	e.wantNotCurrent(e.do("PUT", r.path("/prekey"), r.upload(2), old), 3) // the statement's certificate, which an upload's pass is under
	e.want(put(2, 2), 200, "")
	// The mailbox is now known by certificate 3: the pass under 2, taken a
	// moment ago, is refused, and so is a statement under 2.
	e.wantNotCurrent(poll(old), 3)
	e.want(poll(r.pass(2)), 200, "")
	r.prekeyUnder(r.work[2], 9, now.Add(time.Hour), nil)
	e.want(put(9, 9), 401, protocol.CodeCertificateSuperseded)
	// Another certificate of the current serial is not the current one.
	current := r.work[3]
	r.prekeyUnder(r.certify(3), 3, now.Add(time.Hour), nil)
	e.want(put(3, 3), 401, protocol.CodeCertificateSuperseded)
	// A higher serial under the current certificate is taken.
	r.work[3] = current
	r.prekeyUnder(current, 3, now.Add(time.Hour), nil)
	e.want(put(3, 3), 200, "")
	e.want(poll(r.pass(3)), 200, "")
	// A prekey's key is not compared with the ones before: a new key each
	// renewal is the client's rule (PROTOCOL.md §12.4).
	r.prekeyUnder(current, 4, now.Add(time.Hour), r.keys[2])
	e.want(put(4, 4), 200, "") // a live retired key
	// Under the mailbox's current certificate the serial must rise.
	r.prekeyUnder(current, 3, now.Add(2*time.Hour), nil)
	e.want(put(3, 3), 409, protocol.CodeSerialTooLow)

	// A certificate that has ended signs nothing, exact at the server's
	// clock: no statement and no pass.
	e.clock.Add(DefaultLimits().MaxCertificateLifetime)
	r.prekeyUnder(current, 5, e.clock.Now().Add(time.Hour), nil)
	e.want(e.do("PUT", r.path("/prekey"), r.upload(5), ""), 400, protocol.CodeInvalidValidityPeriod)
	e.want(poll(e.passFor(current, r.id.Address(), e.name())), 401, protocol.CodePassExpired)
	// The mailbox comes back with a prekey under a new one.
	r.prekeyUnder(r.certify(5), 5, e.clock.Now().Add(time.Hour), nil)
	e.want(put(5, 5), 200, "")
	e.want(poll(r.pass(5)), 200, "")

	// A mailbox's statements are ordered by rank first. A later certificate
	// passes any serial under an earlier one: the mailbox moves to
	// certificate 6 at prekey serial 1, below the 5 it stood at, and the
	// serial rises from there. An earlier certificate is refused whatever
	// serial comes under it.
	r.prekeyUnder(r.certify(6), 1, e.clock.Now().Add(time.Hour), nil)
	e.want(put(1, 1), 200, "")
	e.want(poll(r.pass(1)), 200, "")
	e.want(poll(r.pass(5)), 401, protocol.CodeCertificateSuperseded)
	r.prekeyUnder(r.work[6], 1, e.clock.Now().Add(2*time.Hour), nil)
	e.want(put(1, 1), 409, protocol.CodeSerialTooLow)
	r.prekeyUnder(r.work[5], 9, e.clock.Now().Add(time.Hour), nil)
	e.want(put(9, 9), 401, protocol.CodeCertificateSuperseded)
	r.prekeyUnder(r.work[6], 2, e.clock.Now().Add(time.Hour), nil)
	e.want(put(2, 2), 200, "")
}

func TestSendPipeline(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	a, b := e.mailbox(), e.mailbox()
	bMailbox, _ := e.store.Mailbox(ctx, b.Address())
	pqRecipient, _ := bMailbox.Prekey.Recipient()

	// seal encrypts to the given recipients. What is inside is the
	// recipient's to judge: the server sees an age file and a pass.
	seal := func(rs ...age.Recipient) sealed {
		var ct bytes.Buffer
		w, err := age.Encrypt(&ct, rs...)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, `{"v":1}`)
		_ = w.Close()
		return sealedTo(e.statement(b.Address()), ct.Bytes())
	}
	to := "/v1/" + b.Address().String()
	ok := seal(pqRecipient)
	classic, _ := age.GenerateX25519Identity()
	pass := e.pass(a)

	// The pass comes first: with none, nothing of the request is judged,
	// its query and its address included.
	e.want(e.do("POST", to+"/messages", ok, ""), 401, protocol.CodeInvalidPass)
	e.want(e.do("POST", to+"/messages?prekey_sha256=0", ok.ciphertext, ""), 401, protocol.CodeInvalidPass)
	e.wantNoRoute(e.do("POST", "/v1/nope/messages", ok, ""))

	// Then the address, then the query: the statement's hash, once, 64
	// lowercase hex digits, and nothing else. What is wrong is named in
	// member. The sender is the mailbox the pass names, so the query names
	// none.
	e.wantNoRoute(e.do("POST", "/v1/nope/messages?x=1", ok.ciphertext, pass))
	e.want(e.do("POST", "/v1/"+strings.ToUpper(b.Address().String())+"/messages", ok, pass), 400, protocol.CodeInvalidAddress)
	serials := ok.Encode()
	hash := ok.Statement
	for query, member := range map[string]string{
		"":                                        protocol.StatementParam,
		"prekey_sha256=":                          protocol.StatementParam,
		"prekey_sha256=" + strings.ToUpper(hash):  protocol.StatementParam,
		"prekey_sha256=" + hash[:63]:              protocol.StatementParam,
		"prekey_sha256=" + hash + "0":             protocol.StatementParam,
		"prekey_sha256=" + hash[:63] + "g":        protocol.StatementParam,
		"prekey_serial=1&certificate_serial=1":    "certificate_serial",
		serials + "&prekey_serial=1":              "prekey_serial",
		serials + "&" + serials:                   protocol.StatementParam,
		serials + "&from=" + a.Address().String(): "from",
		serials + "&STATEMENT=" + hash:            "STATEMENT",
	} {
		got := e.do("POST", to+"/messages?"+query, ok.ciphertext, pass)
		var p protocol.Problem
		_ = json.Unmarshal(got.body, &p)
		if got.status != 400 || p.Code != protocol.CodeInvalidRequest || p.Member != member || !strings.Contains(p.Detail, member) {
			t.Errorf("?%s: %d %s, member %q; want 400 %s naming %s", query, got.status, p.Code, p.Member, protocol.CodeInvalidRequest, member)
		}
	}
	e.want(e.do("POST", to+"/messages?prekey_sha256="+strings.Repeat("0", 64), ok.ciphertext, pass), 409, protocol.CodePrekeySuperseded)

	// The body is the ciphertext's bytes, whatever its Content-Type says. A
	// body that is no age file, a JSON object of a send's fields among them, is
	// refused as no age file.
	j, _ := json.Marshal(map[string]any{"statement": ok.Statement, "ciphertext": ok.ciphertext})
	for name, body := range map[string][]byte{"no body": nil, "a JSON object": j, "text": []byte("not an age file")} {
		if got := e.do("POST", to+"/messages?"+serials, body, pass); got.status != 400 || got.code() != protocol.CodeInvalidRequest {
			t.Errorf("%s: %d %s, want 400 %s", name, got.status, got.code(), protocol.CodeInvalidRequest)
		}
	}
	e.want(e.do("POST", to+"/messages", seal(classic.Recipient()), pass), 400, protocol.CodeInvalidRecipients)
	two, _ := age.GenerateHybridIdentity()
	e.want(e.do("POST", to+"/messages", seal(pqRecipient, two.Recipient()), pass), 400, protocol.CodeInvalidRecipients)
	// The statement's hash is the current one's: of its bytes as served,
	// never of its signature, and of no other statement.
	cur := mustMailbox(t, e, b.Address())
	for name, named := range map[string][]byte{
		"another statement":               append(slices.Clone(cur.Statement), 'x'),
		"the statement's signature":       cur.Signature,
		"the statement and its signature": append(slices.Clone(cur.Statement), cur.Signature...),
	} {
		stale := ok
		stale.Statement = protocol.StatementHash(named)
		got := e.do("POST", to+"/messages", stale, pass)
		e.want(got, 409, protocol.CodePrekeySuperseded)
		if p := got.problem(); p.PrekeySerial != nil || p.CertificateSerial != nil {
			t.Errorf("%s: prekey_superseded carries members: %s", name, got.body)
		}
	}

	big := relaxed()
	big.MaxSize = 100
	small := newEnv(t, big)
	sa, sb := small.mailbox(), small.mailbox()
	if _, err := sa.Send(ctx, sb.Address(), strings.Repeat("x", 200)); codeOf(err) != protocol.CodeContentTooLarge {
		t.Fatalf("send over the cap: %v", err)
	}
	// The body is read to the sender's cap, the ciphertext's bytes, and no
	// further: past it is content_too_large with the cap in limit, whether a
	// Content-Length says so before the body is read or the body runs past
	// it as it arrives. The address and the query are judged first.
	sto, spass := "/v1/"+sb.Address().String()+"/messages", small.pass(sa)
	tooLarge := func(r reply) {
		t.Helper()
		var p protocol.Problem
		if err := json.Unmarshal(r.body, &p); err != nil || r.status != 413 || p.Code != protocol.CodeContentTooLarge || p.Limit == nil || *p.Limit != 100 {
			t.Fatalf("over the cap: %d %s", r.status, r.body)
		}
	}
	small.want(small.do("POST", sto+"?x=1", make([]byte, 101), spass), 400, protocol.CodeInvalidRequest)
	small.want(small.do("POST", "/v1/x_nope/messages?"+serials, make([]byte, 101), spass), 400, protocol.CodeInvalidAddress)
	tooLarge(small.do("POST", sto+"?"+serials, make([]byte, 101), spass))
	small.want(small.do("POST", sto+"?"+serials, make([]byte, 100), spass), 400, protocol.CodeInvalidRequest)
	// A body of no known length goes chunked, with no Content-Length.
	chunked, _ := http.NewRequest(http.MethodPost, small.srv.URL+sto+"?"+serials, io.MultiReader(bytes.NewReader(make([]byte, 101))))
	chunked.Header.Set("Authorization", spass)
	resp, err := http.DefaultClient.Do(chunked)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tooLarge(reply{status: resp.StatusCode, header: resp.Header, body: body})

	// A pass that names no mailbox here, and a recipient that is none.
	unregistered := e.raw()
	unregistered.prekey(1, e.clock.Now().Add(time.Hour), nil)
	e.want(e.do("POST", to+"/messages", ok, unregistered.pass(1)), 403, protocol.CodeSenderNotRegistered)
	e.want(e.do("POST", "/v1/"+unregistered.id.Address().String()+"/messages", ok, pass), 404, protocol.CodeMailboxNotFound)
	// A pass that is not the mailbox's it names: under a certificate the server
	// never saw, and with its signature changed.
	other := e.raw()
	other.signer, other.id = identityOf(t, a), a.Identity()
	e.want(e.do("POST", to+"/messages", ok, e.passFor(other.certify(7), a.Address(), e.name())), 401, protocol.CodeCertificateSuperseded)
	e.clock.Add(-protocol.PassLifetime)
	ranOut := e.pass(a)
	e.clock.Add(protocol.PassLifetime)
	e.want(e.do("POST", to+"/messages", ok, ranOut), 401, protocol.CodePassExpired)

	// A registered sender the server has since forgotten.
	c := e.raw().register(time.Hour)
	if err := e.store.DeleteMailbox(t.Context(), c.id.Address()); err != nil { // as the TTL deletes it
		t.Fatal(err)
	}
	e.want(e.do("POST", to+"/messages", ok, c.pass(1)), 403, protocol.CodeSenderNotRegistered)

	first := e.do("POST", to+"/messages", ok, pass)
	e.want(first, 201, "")
	retry := e.do("POST", to+"/messages", ok, pass)
	e.want(retry, 200, "")
	if !bytes.Equal(first.body, retry.body) {
		t.Fatalf("a retry's receipt %s is not the original %s", retry.body, first.body)
	}
	// The same ciphertext under another mailbox's pass: the receipt held, as
	// for any post of bytes the mailbox holds unacked (PROTOCOL.md §11.10 step
	// 6), and nothing new stored.
	d := e.mailbox()
	again := e.do("POST", to+"/messages", ok, e.pass(d))
	e.want(again, 200, "")
	if !bytes.Equal(first.body, again.body) {
		t.Fatalf("another sender's post of the same bytes: receipt %s, not the original %s", again.body, first.body)
	}
	// What the recipient is handed: in the list, the id and the
	// ciphertext's size, and no sender (§11.11); on the fetch, the
	// ciphertext exactly as posted, and nothing else.
	var rcpt protocol.Receipt
	_ = json.Unmarshal(first.body, &rcpt)
	listed := e.do("GET", "/v1/"+b.Address().String()+"/messages", nil, e.pass(b))
	list := listOf(t, listed)
	if len(list.Messages) != 1 || list.Messages[0].ID != rcpt.ID || list.Messages[0].Size != int64(len(ok.ciphertext)) {
		t.Fatalf("the list: %+v", list)
	}
	if bytes.Contains(listed.body, []byte(`"from"`)) {
		t.Fatalf("the list names a sender: %s", listed.body)
	}
	fetched := e.do("GET", "/v1/"+b.Address().String()+"/messages/"+rcpt.ID, nil, e.pass(b))
	e.want(fetched, 200, "")
	if !bytes.Equal(fetched.body, ok.ciphertext) || fetched.header.Get("Content-Type") != protocol.CiphertextContentType ||
		fetched.header.Get("Content-Length") != strconv.Itoa(len(ok.ciphertext)) {
		t.Fatalf("a fetched message: %v, %d bytes", fetched.header, len(fetched.body))
	}

	// Revoked addresses, A a sender and F a recipient, each kept as the route
	// keeps it: by its identity's own signature, with the mailbox's record left
	// in place, which the revocation answers for. The route itself is
	// TestRevocation.
	f := e.mailbox()
	for _, mailbox := range []*client.Mailbox{a, f} {
		rv := record(t, mailbox)
		if err := e.store.Revoke(ctx, mailbox.Address(), &Revocations{Identity: rv.Identity, Address: rv.Revocation}, ExpectAnything); err != nil {
			t.Fatal(err)
		}
	}
	e.want(e.do("POST", to+"/messages", seal(pqRecipient), pass), 403, protocol.CodeSenderRevoked)
	e.want(e.do("POST", "/v1/"+f.Address().String()+"/messages", seal(pqRecipient), e.pass(d)), 410, protocol.CodeMailboxRevoked)
	e.want(e.do("GET", "/v1/"+a.Address().String(), nil, ""), 410, protocol.CodeMailboxRevoked)
	e.want(e.do("GET", "/v1/"+a.Address().String()+"/messages", nil, pass), 410, protocol.CodeMailboxRevoked)

	// An expired recipient prekey.
	e.clock.Add(protocol.MaxPrekeyLifetime)
	e.want(e.do("POST", to+"/messages", seal(pqRecipient), e.pass(d)), 409, protocol.CodePrekeyExpired)
}

// greaseRecipient adds a grease stanza, as rage and pyrage do.
type greaseRecipient struct{}

func (greaseRecipient) Wrap([]byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: "x-grease", Args: []string{"a", "b"}, Body: []byte("junk")}}, nil
}

func (g greaseRecipient) WrapWithLabels(k []byte) ([]*age.Stanza, []string, error) {
	return postQuantum{g}.WrapWithLabels(k)
}

// postQuantum is r, labelled post-quantum, as age requires of a recipient
// beside a post-quantum one: a stanza of r beside the mailbox's own.
type postQuantum struct{ r age.Recipient }

func (p postQuantum) Wrap(k []byte) ([]*age.Stanza, error) { return p.r.Wrap(k) }

func (p postQuantum) WrapWithLabels(k []byte) ([]*age.Stanza, []string, error) {
	s, err := p.r.Wrap(k)
	return s, []string{"postquantum"}, err
}

func TestGreaseIsIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	a, b := e.mailbox(), e.mailbox()
	bMailbox, _ := e.store.Mailbox(ctx, b.Address())
	rcpt, _ := bMailbox.Prekey.Recipient()
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, rcpt, greaseRecipient{})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "x")
	_ = w.Close()
	e.want(e.do("POST", "/v1/"+b.Address().String()+"/messages", sealedTo(e.statement(b.Address()), ct.Bytes()), e.pass(a)), 201, "")
}

// A file whose one stanza is grease has no native stanza: it is not said to
// have more than one (dromas-dev/dromas-client#417 item 4), and is told
// it has no recipient, as PROTOCOL.md §11.10 step 7 has it. Its stanzas are
// read as a reader reads them (protocol.ReadStanzas).
func TestAFileWithNoNativeStanzaIsNotSaidToHaveTwo(t *testing.T) {
	t.Parallel()
	var ct bytes.Buffer
	w, _ := age.Encrypt(&ct, greaseRecipient{})
	_ = w.Close()
	st, err := protocol.ReadStanzas(ct.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	p := checkStanzas(st, nil)
	if p == nil || strings.Contains(p.detail, "more than one") || p.hint == "encrypt to one recipient only" || p.hint != "the file has no recipient: encrypt to the mailbox's prekey" {
		t.Fatalf("%d native stanza(s): %+v", len(st.Native), p)
	}
}

// otherRecipient adds a stanza of a type that is neither native nor grease.
type otherRecipient struct{}

func (otherRecipient) Wrap([]byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: "x-other", Body: []byte("junk")}}, nil
}

func (o otherRecipient) WrapWithLabels(k []byte) ([]*age.Stanza, []string, error) {
	return postQuantum{o}.WrapWithLabels(k)
}

// A send whose stanzas a mailbox does not take is refused invalid_recipients
// with the hint of its case, in PROTOCOL.md §11.10 step 7's order: a stanza
// of another type first, an X25519 one among them, whatever else the file
// holds; then no native stanza; then more than one.
func TestEachWrongRecipientTypeIsToldItsOwnCase(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	a, b := e.mailbox(), e.mailbox()
	mailbox, _ := e.store.Mailbox(ctx, b.Address())
	own, err := mailbox.Prekey.Recipient()
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := age.GenerateHybridIdentity()
	x25519, _ := age.GenerateX25519Identity()
	const another, none, two = "encrypt to the mailbox's prekey", "the file has no recipient: encrypt to the mailbox's prekey", "encrypt to one recipient only"
	for _, c := range []struct {
		name string
		rs   []age.Recipient
		hint string
	}{
		{"a stanza of another type beside the mailbox's own", []age.Recipient{own, otherRecipient{}}, another},
		{"a stanza of another type alone", []age.Recipient{otherRecipient{}}, another},
		{"a stanza of another type and two native", []age.Recipient{own, stranger.Recipient(), otherRecipient{}}, another},
		{"a stanza of another type and grease", []age.Recipient{greaseRecipient{}, otherRecipient{}}, another},
		{"an X25519 stanza alone", []age.Recipient{x25519.Recipient()}, another},
		{"an X25519 stanza beside the mailbox's own", []age.Recipient{own, postQuantum{x25519.Recipient()}}, another},
		{"grease alone", []age.Recipient{greaseRecipient{}}, none},
		{"two native", []age.Recipient{own, stranger.Recipient()}, two},
		{"two native beside grease", []age.Recipient{greaseRecipient{}, stranger.Recipient(), own}, two},
	} {
		var ct bytes.Buffer
		w, err := age.Encrypt(&ct, c.rs...)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_, _ = io.WriteString(w, "x")
		_ = w.Close()
		got := e.do("POST", "/v1/"+b.Address().String()+"/messages", sealedTo(e.statement(b.Address()), ct.Bytes()), e.pass(a))
		if p := got.problem(); got.status != 400 || p.Code != protocol.CodeInvalidRecipients || p.Hint != c.hint {
			t.Errorf("%s: %d %s, hint %q; want 400 %s, hint %q", c.name, got.status, p.Code, p.Hint, protocol.CodeInvalidRecipients, c.hint)
		}
	}
}

func TestPerIPLimits(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.SendsPerMinutePerIP = 1
	e := newEnv(t, l)
	a, b := e.mailbox(), e.mailbox()
	send(t, a, b, "1")
	_, err := a.Send(context.Background(), b.Address(), "2")
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Problem.Code != protocol.CodeRateLimited {
		t.Fatalf("second send in a minute from one IP: %v", err)
	}
	if ae.RetryAfter <= 0 || !strings.Contains(err.Error(), "the server asks to wait "+strconv.Itoa(int(ae.RetryAfter/time.Second))+" seconds") {
		t.Fatalf("the error does not say the wait Retry-After gives (%s): %v", ae.RetryAfter, err)
	}
}

// Behind a proxy every request comes from the proxy's address: per-IP limits
// key on the last address of X-Forwarded-For from a trusted proxy, the one
// that proxy wrote, and on the peer otherwise, so no one outside can pick
// their own bucket. The limit read here is the one on sends, which is taken
// before a send's pass is looked at.
func TestClientIPFromTrustedProxy(t *testing.T) {
	t.Parallel()
	l := relaxed()
	l.SendsPerMinutePerIP = 1
	clk := time.Now()
	store := NewMemStore(func() time.Time { return clk })
	for _, c := range []struct {
		name    string
		trusted []netip.Prefix
		second  int // the status of a second call from another client
	}{
		{"trusted peer: one bucket per client", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, http.StatusUnauthorized},
		{"untrusted peer: the header is ignored", nil, http.StatusTooManyRequests},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(apitest.Handler(t, New(Config{Store: store, Limits: l, TrustedProxies: c.trusted}).Handler()))
			defer srv.Close()
			call := func(ip string) int {
				req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/"+protocol.Address{1}.String()+"/messages", nil)
				req.Header.Set("X-Forwarded-For", ip)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			if got := call("192.0.2.1"); got != http.StatusUnauthorized {
				t.Fatalf("first call: %d", got)
			}
			if got := call("192.0.2.2"); got != c.second {
				t.Fatalf("second call, another client: %d, want %d", got, c.second)
			}
			if c.trusted != nil {
				if got := call("192.0.2.1"); got != http.StatusTooManyRequests {
					t.Fatalf("the same client again: %d, want 429", got)
				}
			}
		})
	}
}

// The client is the LAST address of X-Forwarded-For from a trusted proxy,
// read across every line of it as one list: the entries before it are the
// caller's own words, and CF-Connecting-IP is no proxy's word here at all.
// An entry that is not an address leaves the peer, and so does every header
// from a peer that is not trusted.
func TestTheClientIsTheLastForwardedAddress(t *testing.T) {
	t.Parallel()
	loopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	s := New(Config{Store: NewMemStore(time.Now), Limits: relaxed(), TrustedProxies: loopback})
	other := New(Config{Store: NewMemStore(time.Now), Limits: relaxed()})
	for _, c := range []struct {
		name   string
		s      *Server
		header []string // name, value, …
		want   string
	}{
		{"one address", s, []string{"X-Forwarded-For", "203.0.113.9"}, "203.0.113.9"},
		{"the caller's own entries first", s, []string{"X-Forwarded-For", "192.0.2.1, 198.51.100.7,203.0.113.9"}, "203.0.113.9"},
		{"two lines, one list", s, []string{"X-Forwarded-For", "192.0.2.1", "X-Forwarded-For", "2001:db8::9"}, "2001:db8::9"},
		{"a zone is no part of it", s, []string{"X-Forwarded-For", "fe80::1%eth0"}, "fe80::1"},
		{"the last is not an address", s, []string{"X-Forwarded-For", "203.0.113.9, unknown"}, "127.0.0.1"},
		{"CF-Connecting-IP is not read", s, []string{"CF-Connecting-IP", "203.0.113.9"}, "127.0.0.1"},
		{"no header", s, nil, "127.0.0.1"},
		{"an untrusted peer", other, []string{"X-Forwarded-For", "203.0.113.9"}, "127.0.0.1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "127.0.0.1:4321"
		for i := 0; i+1 < len(c.header); i += 2 {
			r.Header.Add(c.header[i], c.header[i+1])
		}
		if got := c.s.clientIP(r); got != c.want {
			t.Errorf("%s: the client is %q, want %q", c.name, got, c.want)
		}
	}
}

// A send must name the mailbox's current prekey statement, so after a renewal
// no message is taken for the retired key: a send naming its statement is
// stale, and the refusal carries no members. The mailbox may then delete the
// key.
func TestSendNamesTheCurrentPrekey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, relaxed())
	ctx := context.Background()
	a, b := e.mailbox(), e.mailbox()
	old, _ := e.store.Mailbox(ctx, b.Address())
	oldRecipient, _ := old.Prekey.Recipient()
	e.clock.Add(protocol.PrekeyLifetime / 2) // a renewal well before not_after
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatalf("rekey: %v", err)
	}
	// sealOld seals to the retired key, naming its statement.
	sealOld := func(body string) sealed {
		var ct bytes.Buffer
		w, _ := age.Encrypt(&ct, oldRecipient)
		_, _ = io.WriteString(w, body)
		_ = w.Close()
		return sealedTo(old.Statement, ct.Bytes())
	}
	to := "/v1/" + b.Address().String()
	stale := e.do("POST", to+"/messages", sealOld("named the retired statement"), e.pass(a))
	e.want(stale, 409, protocol.CodePrekeySuperseded)
	if p := stale.problem(); p.PrekeySerial != nil || p.CertificateSerial != nil {
		t.Errorf("prekey_superseded carries members: %s", stale.body)
	}
	send(t, a, b, "after the renewal") // to the new key
	if res := receive(t, b); len(res.Delivered) != 1 {
		t.Fatalf("delivered %d, want 1", len(res.Delivered))
	}
}

// A mailbox renews its prekey RenewalsPerDay times at once, then is told to wait
// for the next, which comes back a day divided by that number later; an identical retry of the current statement
// is not a renewal.
func TestRenewalLimits(t *testing.T) {
	t.Parallel()
	l := relaxed()
	// The Go client's mailbox is signed for by its identity: each of its renewals is by
	// its current signer, the identity, and counts under the renewals; a
	// renewal under a later certificate counts under the certificates
	// (TestTheIdentitysActsAreCountedApart).
	l.RenewalsPerDay, l.CertificatesPerDay, l.RenewalsBurst, l.CertificatesBurst = 3, 3, 3, 3
	e := newEnv(t, l)
	ctx := context.Background()
	b := e.mailbox()
	for i := range 3 {
		if _, err := b.Rekey(ctx); err != nil {
			t.Fatalf("renewal %d: %v", i+1, err)
		}
	}
	_, err := b.Rekey(ctx)
	var ae *client.APIError
	if !limitedBy(err, protocol.QuotaRenewals) || !errors.As(err, &ae) || ae.RetryAfter != 8*time.Hour || ae.Problem.QuotaValue == nil || *ae.Problem.QuotaValue != 3 {
		t.Fatalf("a fourth renewal at once, of three a day: %v", err)
	}
	cur, _ := e.store.Mailbox(ctx, b.Address())
	e.want(e.do("PUT", "/v1/"+b.Address().String()+"/prekey", protocol.PrekeyRequest{Prekey: cur.Statement, PrekeySignature: cur.Signature}, e.pass(b)), 200, "")
	e.clock.Add(8*time.Hour - time.Second)
	if _, err := b.Rekey(ctx); !limitedBy(err, protocol.QuotaRenewals) {
		t.Fatalf("a renewal a second before the next comes back: %v", err)
	}
	e.clock.Add(time.Second)
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatalf("a renewal once the next came back: %v", err)
	}
}

// unusedBitsSet returns body with the unused bits of its last base64 field
// that has padding set: the same bytes to a lax decoder, and not base64 in
// its one encoding.
func unusedBitsSet(t *testing.T, body []byte) []byte {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	i := bytes.LastIndex(body, []byte(`="`))
	for i > 0 && body[i-1] == '=' {
		i--
	}
	if i < 1 {
		t.Fatal("no base64 field with padding in the body")
	}
	c := strings.IndexByte(alphabet, body[i-1])
	if c < 0 || c%4 != 0 {
		t.Fatalf("the last base64 field is not in its one encoding: %q", body[i-1])
	}
	out := append([]byte{}, body...)
	out[i-1] = alphabet[c+1]
	return out
}
