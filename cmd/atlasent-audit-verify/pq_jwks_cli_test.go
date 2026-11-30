package main

// CLI black-box tests for loading the published post-quantum trust-root file
// (schema atlasent-pq-verifier-keys/v1, ML-DSA-65 keys as JOSE AKP JWKs)
// alongside the Ed25519 one by passing --keys more than once. The keys are
// derived at test time from the committed dual-signed fixture's own embedded
// keys, so they cannot drift from it.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
)

const publishedPQFile = "../../internal/keys/testdata/atlasent-pq-verifier-keys.json"

func pqFixtureEd25519(t *testing.T) ed25519.PublicKey {
	t.Helper()
	_, f := readPQFixture(t)
	block, _ := pem.Decode([]byte(f.PublicKeyPEM))
	if block == nil {
		t.Fatal("fixture public_key_pem does not decode")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return pub.(ed25519.PublicKey)
}

func pqFixtureMLDSA(t *testing.T) []byte {
	t.Helper()
	_, f := readPQFixture(t)
	raw, err := base64.StdEncoding.DecodeString(f.MLPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func jsonFile(t *testing.T, name string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return writeTemp(t, name, b)
}

func edJWK(kid string, revoked bool, pub ed25519.PublicKey) map[string]any {
	return map[string]any{
		"kid": kid, "role": "R3_audit", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
		"x": base64.RawURLEncoding.EncodeToString(pub), "valid_from": "2026-01-01T00:00:00Z",
		"valid_until": "2027-12-01T00:00:00Z", "replaced_by": nil, "revoked": revoked, "tenant": nil,
	}
}

func akpJWK(kid string, revoked bool, pub []byte) map[string]any {
	return map[string]any{
		"kid": kid, "role": "R3_audit", "kty": "AKP", "alg": "ML-DSA-65",
		"pub": base64.RawURLEncoding.EncodeToString(pub), "valid_from": "2026-01-01T00:00:00Z",
		"valid_until": "2027-12-01T00:00:00Z", "replaced_by": nil, "revoked": revoked, "tenant": nil,
	}
}

// classicFile writes an atlasent-verifier-keys/v1 file with the fixture's
// Ed25519 key under its key_id, plus any extra entries.
func classicFile(t *testing.T, extra ...map[string]any) string {
	t.Helper()
	_, f := readPQFixture(t)
	keys := append([]map[string]any{edJWK(f.KeyID, false, pqFixtureEd25519(t))}, extra...)
	return jsonFile(t, "atlasent-verifier-keys.json", map[string]any{
		"schema": "atlasent-verifier-keys/v1", "issued_at": "2026-11-29T00:00:00Z", "keys": keys,
	})
}

// pqFile writes an atlasent-pq-verifier-keys/v1 file with the fixture's
// ML-DSA-65 key under its ml_dsa_key_id. A revoked fixture key needs one
// unrelated active key beside it, because a file with no active key is
// refused.
func pqFile(t *testing.T, revoked bool) string {
	t.Helper()
	_, f := readPQFixture(t)
	keys := []map[string]any{akpJWK(f.MLKeyID, revoked, pqFixtureMLDSA(t))}
	if revoked {
		other := append([]byte(nil), pqFixtureMLDSA(t)...)
		other[0] ^= 0xff
		keys = append(keys, akpJWK("unrelated-active", false, other))
	}
	return jsonFile(t, "atlasent-pq-verifier-keys.json", map[string]any{
		"schema": "atlasent-pq-verifier-keys/v1", "issued_at": "2026-11-29T00:00:00Z", "keys": keys,
	})
}

// The two published files together anchor both signatures, in either order.
func TestCLIPQJWKSWithClassicJWKSStrictlyAcceptsTheFixture(t *testing.T) {
	classic, pq := classicFile(t), pqFile(t, false)
	for _, order := range [][2]string{{classic, pq}, {pq, classic}} {
		out, code := run(t, "--chain", pqFixture, "--keys", order[0], "--keys", order[1], "--require-signatures", "--require-ml-dsa")
		if code != 0 {
			t.Fatalf("exit=%d\n%s", code, out)
		}
		mustContain(t, out,
			"[OK  ] Envelope signature (key_id=pq-fixture-ed25519, trusted key)",
			"[OK  ] Post-quantum co-signature (ML-DSA-65) (ml_dsa_key_id=pq-fixture-ml-dsa-65, trusted key)",
			"ACCEPTED (--require-ml-dsa)", "ACCEPTED (--require-signatures)")
		if strings.Contains(out, "NOT ACCEPTED") {
			t.Fatalf("NOT ACCEPTED in a passing run:\n%s", out)
		}
	}

	out, code := run(t, "--chain", pqFixture, "--keys", classic, "--keys", pq, "--json")
	if code != 0 {
		t.Fatalf("--json exit=%d\n%s", code, out)
	}
	var r struct {
		Envelope string `json:"envelope_integrity"`
		PQ       string `json:"pq_signature_integrity"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if r.Envelope != "verified" || r.PQ != "verified" {
		t.Fatalf("envelope_integrity=%q pq_signature_integrity=%q, want verified/verified", r.Envelope, r.PQ)
	}
}

// The PQ file alone anchors the co-signature and nothing else: its keys never
// resolve as Ed25519, so the outer signature stays untrusted.
func TestCLIPQJWKSAloneAnchorsOnlyTheCoSignature(t *testing.T) {
	pq := pqFile(t, false)
	out, code := run(t, "--chain", pqFixture, "--keys", pq, "--require-ml-dsa")
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, out)
	}
	mustContain(t, out, "(ml_dsa_key_id=pq-fixture-ml-dsa-65, trusted key)", "ACCEPTED (--require-ml-dsa)")
	if strings.Contains(out, "key_id=pq-fixture-ed25519, trusted key") {
		t.Fatalf("an ML-DSA file anchored the Ed25519 signature:\n%s", out)
	}
	if _, code := run(t, "--chain", pqFixture, "--keys", pq, "--require-signatures"); code != 1 {
		t.Fatalf("--require-signatures with only the PQ file: exit=%d, want 1", code)
	}
}

// A revoked ML-DSA key is not loaded, so it cannot anchor the co-signature.
func TestCLIPQJWKSRevokedKeyDoesNotVerify(t *testing.T) {
	out, code := run(t, "--chain", pqFixture, "--keys", classicFile(t), "--keys", pqFile(t, true), "--require-ml-dsa")
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, `JWKS key "pq-fixture-ml-dsa-65" not loaded (revoked)`, "PQ_SIGNATURE_UNTRUSTED_KEY", "NOT ACCEPTED (--require-ml-dsa)")
	if strings.Contains(out, "ml_dsa_key_id=pq-fixture-ml-dsa-65, trusted key") {
		t.Fatalf("a revoked key anchored the co-signature:\n%s", out)
	}
}

// A kid in both files is refused before anything is verified.
func TestCLIPQJWKSKidInBothFilesIsRefused(t *testing.T) {
	_, f := readPQFixture(t)
	other, _, _ := ed25519.GenerateKey(nil)
	for name, classic := range map[string]string{
		"active in both":              classicFile(t, edJWK(f.MLKeyID, false, other)),
		"revoked in the classic file": classicFile(t, edJWK(f.MLKeyID, true, other)),
	} {
		out, code := run(t, "--chain", pqFixture, "--keys", classic, "--keys", pqFile(t, false))
		if code != 2 {
			t.Fatalf("%s: exit=%d, want 2\n%s", name, code, out)
		}
		mustContain(t, out, "error: load keys", `kid "pq-fixture-ml-dsa-65" appears in both`)
	}
}

// The Ed25519 file still refuses an active ML-DSA key, through the CLI too:
// that is the behaviour that keeps such a key out of it.
func TestCLIClassicJWKSStillRefusesAnAKPKey(t *testing.T) {
	_, f := readPQFixture(t)
	classic := classicFile(t, akpJWK(f.MLKeyID, false, pqFixtureMLDSA(t)))
	out, code := run(t, "--chain", pqFixture, "--keys", classic)
	if code != 2 {
		t.Fatalf("exit=%d, want 2\n%s", code, out)
	}
	mustContain(t, out, "error: load keys", "is not an Ed25519 EdDSA OKP key")
}

// The PQ file exactly as first published (no keys) is refused as empty, not as
// an unknown document, and the error names the file.
func TestCLIPublishedEmptyPQFileIsRefused(t *testing.T) {
	out, code := run(t, "--chain", pqFixture, "--keys", classicFile(t), "--keys", publishedPQFile)
	if code != 2 {
		t.Fatalf("exit=%d, want 2\n%s", code, out)
	}
	mustContain(t, out, "error: load keys", publishedPQFile, "no active R3_audit ML-DSA-65 keys")
}

// An empty --keys value adds nothing, as before the flag was repeatable.
func TestCLIEmptyKeysValueIsNotAKeyFile(t *testing.T) {
	out, code := run(t, "--chain", pqFixture, "--keys", "", "--require-signatures")
	if code != 2 || !strings.Contains(out, "--require-signatures requires --keys") {
		t.Fatalf("exit=%d\n%s", code, out)
	}
	out, code = run(t, "--chain", pqFixture, "--keys", "", "--keys", pqKeyfile(t, "ml-dsa"), "--require-ml-dsa")
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, out)
	}
}
