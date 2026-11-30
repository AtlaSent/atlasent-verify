package keys

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A copy of the post-quantum trust-root file as atlasent-keys first ships it:
// schema atlasent-pq-verifier-keys/v1 with an empty keys array.
const publishedPQJWKS = "testdata/atlasent-pq-verifier-keys.json"

func akpEntry(kid, role string, revoked bool, pub []byte) map[string]any {
	return map[string]any{
		"kid": kid, "role": role, "kty": "AKP", "alg": "ML-DSA-65",
		"pub": base64.RawURLEncoding.EncodeToString(pub), "valid_from": "2026-12-01T00:00:00Z",
		"valid_until": "2027-12-01T00:00:00Z", "replaced_by": nil, "revoked": revoked, "tenant": nil,
	}
}

func pqDoc(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	if keys == nil {
		keys = []map[string]any{}
	}
	b, err := json.Marshal(map[string]any{"schema": "atlasent-pq-verifier-keys/v1", "issued_at": "2026-11-29T00:00:00Z", "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mlPub(t *testing.T) []byte {
	t.Helper()
	return genMLDSA(t, mldsa.MLDSA65()).PublicKey().Bytes()
}

func TestPQJWKSLoadsAnAKPKeyIntoTheMLDSAMapOnly(t *testing.T) {
	pub := mlPub(t)
	s, err := Parse(pqDoc(t, akpEntry("ml-1", "R3_audit", false, pub)))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.MLDSA65PublicKey("ml-1")
	if !ok || !bytes.Equal(got, pub) {
		t.Fatal("ml-1 did not load as the ML-DSA-65 key")
	}
	if _, ok := s.PublicKey("ml-1"); ok {
		t.Fatal("a PQ JWKS kid resolved as an Ed25519 key")
	}
	if len(s.KIDs()) != 1 || len(s.Skipped()) != 0 {
		t.Fatalf("KIDs=%v Skipped=%v", s.KIDs(), s.Skipped())
	}
}

// The same ML-DSA-65 key must resolve identically from PEM and from the JWKS.
func TestPQJWKSMatchesPEMForTheSameKey(t *testing.T) {
	pk := genMLDSA(t, mldsa.MLDSA65()).PublicKey()
	fromPEM, err := Parse(mldsaPEM(t, "ml-1", pk))
	if err != nil {
		t.Fatal(err)
	}
	fromJWKS, err := Parse(pqDoc(t, akpEntry("ml-1", "R3_audit", false, pk.Bytes())))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := fromPEM.MLDSA65PublicKey("ml-1")
	b, _ := fromJWKS.MLDSA65PublicKey("ml-1")
	if !bytes.Equal(a, b) {
		t.Fatal("PEM and PQ JWKS loaded different keys for the same kid")
	}
}

// A revoked key, or a key for any role but R3_audit, is not loaded and is
// reported, exactly as in the Ed25519 JWKS. It may share a kid with the one
// active key without colliding.
func TestPQJWKSRevokedAndWrongRoleKeysAreNotLoaded(t *testing.T) {
	active := mlPub(t)
	s, err := Parse(pqDoc(t,
		akpEntry("ml-revoked", "R3_audit", true, mlPub(t)),
		akpEntry("ml-permit", "R2_permit", false, mlPub(t)),
		akpEntry("ml-1", "R3_audit", true, mlPub(t)),
		akpEntry("ml-1", "R3_audit", false, active),
	))
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"ml-revoked", "ml-permit"} {
		if _, ok := s.MLDSA65PublicKey(kid); ok {
			t.Errorf("kid %q must not be loaded", kid)
		}
	}
	if got, _ := s.MLDSA65PublicKey("ml-1"); !bytes.Equal(got, active) {
		t.Fatal("did not load the one active R3 key")
	}
	reasons := map[string]string{}
	for _, k := range s.Skipped() {
		reasons[k.Kid] = k.Reason
	}
	if reasons["ml-revoked"] != "revoked" || !strings.Contains(reasons["ml-permit"], "R2_permit") {
		t.Errorf("skip reasons not reported: %v", reasons)
	}
}

func TestPQJWKSRejects(t *testing.T) {
	pub := mlPub(t)
	enc := base64.RawURLEncoding.EncodeToString(pub)
	good := akpEntry("ml-1", "R3_audit", false, pub)
	with := func(k string, v any) map[string]any {
		e := map[string]any{}
		for kk, vv := range good {
			e[kk] = vv
		}
		e[k] = v
		return e
	}
	without := func(k string) map[string]any {
		e := with("_", nil)
		delete(e, "_")
		delete(e, k)
		return e
	}
	// The last character of a 1952-byte encoding carries 2 unused bits. Flip
	// the lowest one: the same 1952 bytes under a lax decoder, refused by a
	// strict one.
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", enc[len(enc)-1])
	nonCanonical := enc[:len(enc)-1] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last|1])
	ml44 := genMLDSA(t, mldsa.MLDSA44()).PublicKey().Bytes()
	ml87 := genMLDSA(t, mldsa.MLDSA87()).PublicKey().Bytes()

	cases := map[string][]byte{
		"empty keys (as first published)": pqDoc(t),
		"no active audit keys":            pqDoc(t, akpEntry("ml-1", "R3_audit", true, pub), akpEntry("ml-2", "R2_permit", false, pub)),
		"missing revoked flag":            pqDoc(t, without("revoked")),
		"missing kid":                     pqDoc(t, with("kid", "")),
		"wrong alg ML-DSA-44":             pqDoc(t, with("alg", "ML-DSA-44")),
		"wrong alg EdDSA":                 pqDoc(t, with("alg", "EdDSA")),
		"missing alg":                     pqDoc(t, without("alg")),
		"wrong kty OKP":                   pqDoc(t, with("kty", "OKP")),
		"missing kty":                     pqDoc(t, without("kty")),
		"padded pub":                      pqDoc(t, with("pub", base64.URLEncoding.EncodeToString(pub))),
		"standard-alphabet pub":           pqDoc(t, with("pub", base64.RawStdEncoding.EncodeToString(append([]byte{0xfb, 0xff}, pub[2:]...)))),
		"non-zero trailing bits":          pqDoc(t, with("pub", nonCanonical)),
		"pub with an embedded newline":    pqDoc(t, with("pub", enc[:100]+"\n"+enc[100:])),
		"short pub (1951 bytes)":          pqDoc(t, with("pub", base64.RawURLEncoding.EncodeToString(pub[:len(pub)-1]))),
		"long pub (1953 bytes)":           pqDoc(t, with("pub", base64.RawURLEncoding.EncodeToString(append(append([]byte{}, pub...), 0)))),
		"ML-DSA-44 key bytes":             pqDoc(t, with("pub", base64.RawURLEncoding.EncodeToString(ml44))),
		"ML-DSA-87 key bytes":             pqDoc(t, with("pub", base64.RawURLEncoding.EncodeToString(ml87))),
		"missing pub":                     pqDoc(t, without("pub")),
		"Ed25519 OKP entry":               pqDoc(t, entry("ml-1", "R3_audit", false, key(t))),
		"duplicate active kid":            pqDoc(t, good, akpEntry("ml-1", "R3_audit", false, mlPub(t))),
		"trailing data":                   append(pqDoc(t, good), []byte(` {}`)...),
		"trailing closing brace":          append(pqDoc(t, good), '}'),
	}
	for name, data := range cases {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
	// Sanity: the base entry the cases mutate is itself accepted, so each
	// rejection above is caused by its mutation.
	if _, err := Parse(pqDoc(t, good)); err != nil {
		t.Fatalf("base entry rejected: %v", err)
	}
}

// The Ed25519 trust-root file keeps refusing an active R3 key that is not
// Ed25519. An ML-DSA key in that file is exactly what would break every
// released verifier, so this loader must not start accepting it there.
func TestJWKSStillRefusesAnActiveAKPKeyInTheEd25519File(t *testing.T) {
	akp := akpEntry("ml-1", "R3_audit", false, mlPub(t))
	_, err := Parse(doc(t, entry("ed-1", "R3_audit", false, key(t)), akp))
	if err == nil || !strings.Contains(err.Error(), "is not an Ed25519 EdDSA OKP key") {
		t.Fatalf("err = %v, want the Ed25519 loader's refusal", err)
	}
	// A revoked AKP entry there is skipped before its type is read, as any
	// revoked entry always was.
	s, err := Parse(doc(t, entry("ed-1", "R3_audit", false, key(t)), akpEntry("ml-1", "R3_audit", true, mlPub(t))))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.MLDSA65PublicKey("ml-1"); ok {
		t.Fatal("the Ed25519 JWKS loaded an ML-DSA key")
	}
}

// Routing is by exact schema: neither file can be read as the other.
func TestJWKSSchemaRouting(t *testing.T) {
	pub := mlPub(t)
	for name, schema := range map[string]string{
		"classic schema":   `"atlasent-verifier-keys/v1"`,
		"near-miss schema": `"atlasent-pq-verifier-keys/v2"`,
		"no schema":        "",
	} {
		if _, err := Parse(withSchema(t, schema, akpEntry("ml-1", "R3_audit", false, pub))); err == nil {
			t.Errorf("%s: an AKP key loaded outside the PQ schema", name)
		}
	}
	if _, err := Parse(withSchema(t, `"atlasent-pq-verifier-keys/v1"`, entry("ed-1", "R3_audit", false, key(t)))); err == nil {
		t.Error("an Ed25519 key loaded under the PQ schema")
	}
}

// The file atlasent-keys publishes is read by the PQ loader, and because it
// ships with no keys it is refused for that reason, not as an unknown schema.
func TestPQJWKSPublishedShapeIsRecognised(t *testing.T) {
	raw, err := os.ReadFile(publishedPQJWKS)
	if err != nil {
		t.Fatal(err)
	}
	if !isPQJWKS(raw) {
		t.Fatal("published PQ file is not routed to the PQ loader; re-check the schema identifier")
	}
	_, err = LoadFile(publishedPQJWKS)
	if err == nil || !strings.Contains(err.Error(), "no active R3_audit ML-DSA-65 keys") {
		t.Fatalf("err = %v, want the empty-file refusal", err)
	}
}

func writeKeyFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFilesMergesTheTwoTrustRootFiles(t *testing.T) {
	dir := t.TempDir()
	ed := key(t)
	ml := mlPub(t)
	classic := writeKeyFile(t, dir, "atlasent-verifier-keys.json", doc(t, entry("ed-1", "R3_audit", false, ed), entry("ed-old", "R3_audit", true, key(t))))
	pq := writeKeyFile(t, dir, "atlasent-pq-verifier-keys.json", pqDoc(t, akpEntry("ml-1", "R3_audit", false, ml), akpEntry("ml-old", "R3_audit", true, mlPub(t))))

	for _, order := range [][]string{{classic, pq}, {pq, classic}} {
		s, err := LoadFiles(order)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := s.PublicKey("ed-1"); !ok || !got.Equal(ed) {
			t.Fatal("ed-1 missing")
		}
		if got, ok := s.MLDSA65PublicKey("ml-1"); !ok || !bytes.Equal(got, ml) {
			t.Fatal("ml-1 missing")
		}
		if _, ok := s.PublicKey("ml-1"); ok {
			t.Fatal("ml-1 resolved as Ed25519")
		}
		if _, ok := s.MLDSA65PublicKey("ed-1"); ok {
			t.Fatal("ed-1 resolved as ML-DSA")
		}
		if len(s.Skipped()) != 2 {
			t.Fatalf("Skipped = %v, want both revoked keys reported", s.Skipped())
		}
	}
}

// One file is exactly LoadFile, error text included.
func TestLoadFilesWithOneFileIsLoadFile(t *testing.T) {
	dir := t.TempDir()
	bad := writeKeyFile(t, dir, "bad.json", doc(t, entry("k1", "R3_audit", true, key(t))))
	_, e1 := LoadFile(bad)
	_, e2 := LoadFiles([]string{bad})
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Fatalf("LoadFile err %v, LoadFiles err %v", e1, e2)
	}
	if _, err := LoadFiles(nil); err == nil {
		t.Fatal("no files accepted")
	}
}

func TestLoadFilesRefusesAKidInTwoFiles(t *testing.T) {
	dir := t.TempDir()
	ml := mlPub(t)
	pemML := writeKeyFile(t, dir, "ml.pem", mldsaPEM(t, "shared", genMLDSA(t, mldsa.MLDSA65()).PublicKey()))
	cases := map[string][2][]byte{
		"active in both": {
			doc(t, entry("shared", "R3_audit", false, key(t))),
			pqDoc(t, akpEntry("shared", "R3_audit", false, ml)),
		},
		"revoked in the classic file, active in the PQ file": {
			doc(t, entry("ed-1", "R3_audit", false, key(t)), entry("shared", "R3_audit", true, key(t))),
			pqDoc(t, akpEntry("shared", "R3_audit", false, ml)),
		},
		"permit key in the classic file, audit key in the PQ file": {
			doc(t, entry("ed-1", "R3_audit", false, key(t)), entry("shared", "R2_permit", false, key(t))),
			pqDoc(t, akpEntry("shared", "R3_audit", false, ml)),
		},
	}
	for name, files := range cases {
		a := writeKeyFile(t, t.TempDir(), "atlasent-verifier-keys.json", files[0])
		b := writeKeyFile(t, t.TempDir(), "atlasent-pq-verifier-keys.json", files[1])
		for _, order := range [][]string{{a, b}, {b, a}} {
			_, err := LoadFiles(order)
			if err == nil || !strings.Contains(err.Error(), `kid "shared" appears in both`) {
				t.Errorf("%s %v: err = %v, want a cross-file duplicate-kid refusal", name, order, err)
			}
		}
	}
	// A PEM file and a JWKS file sharing a kid, and the same file twice.
	pq := writeKeyFile(t, dir, "pq.json", pqDoc(t, akpEntry("shared", "R3_audit", false, ml)))
	for _, order := range [][]string{{pemML, pq}, {pq, pq}} {
		if _, err := LoadFiles(order); err == nil {
			t.Errorf("%v: accepted, want a duplicate-kid refusal", order)
		}
	}
}

// An error names the file it came from.
func TestLoadFilesNamesTheFailingFile(t *testing.T) {
	dir := t.TempDir()
	good := writeKeyFile(t, dir, "good.json", doc(t, entry("ed-1", "R3_audit", false, key(t))))
	empty := writeKeyFile(t, dir, "atlasent-pq-verifier-keys.json", pqDoc(t))
	_, err := LoadFiles([]string{good, empty})
	if err == nil || !strings.Contains(err.Error(), empty) {
		t.Fatalf("err = %v, want it to name %s", err, empty)
	}
}

// The parser refuses trailing data itself. Through Parse such a document never
// reaches it (the routing check's json.Unmarshal refuses it first, and the
// Ed25519 parser then rejects the schema), so this pins the parser's own check
// rather than relying on the routing.
func TestParsePQJWKSRefusesTrailingDataDirectly(t *testing.T) {
	good := pqDoc(t, akpEntry("ml-1", "R3_audit", false, mlPub(t)))
	if _, err := parsePQJWKS(good); err != nil {
		t.Fatal(err)
	}
	for name, tail := range map[string]string{"object": ` {}`, "closing brace": `}`, "closing bracket": `]`, "garbage": ` x`} {
		if _, err := parsePQJWKS(append(append([]byte{}, good...), tail...)); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
	if _, err := parsePQJWKS(append(append([]byte{}, good...), " \n\t"...)); err != nil {
		t.Errorf("trailing whitespace refused: %v", err)
	}
}
