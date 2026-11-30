package main

// CLI black-box tests for the optional ML-DSA-65 (FIPS 204) co-signature on a
// signed export envelope, and for --require-ml-dsa. The valid case runs
// against the COMMITTED fixture testdata/pq/dual-signed-export.json (generated
// by testdata/pq/gen/main.go from fixed seeds); cases that need the Ed25519
// key re-signed after tampering generate their own keys at test time.

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AtlaSent/atlasent-verify/internal/jcs"
)

var pqFixture = filepath.Join("..", "..", "testdata", "pq", "dual-signed-export.json")

type pqFixtureKeys struct {
	KeyID        string `json:"key_id"`
	PublicKeyPEM string `json:"public_key_pem"`
	MLKeyID      string `json:"ml_dsa_key_id"`
	MLPublicKey  string `json:"ml_dsa_public_key"`
}

func readPQFixture(t *testing.T) (raw []byte, f pqFixtureKeys) {
	t.Helper()
	raw, err := os.ReadFile(pqFixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return raw, f
}

// pqKeyfile writes a --keys PEM file derived from the fixture's own embedded
// keys (no key file is committed; *.pem is gitignored). mlMode selects what
// the ML-DSA kid resolves to:
//
//	"ml-dsa"  the fixture's ML-DSA-65 key (trusted path)
//	"none"    nothing (ml_dsa_key_id not in --keys: embedded-key path)
//	"ed25519" the fixture's Ed25519 key, under the ML-DSA kid
func pqKeyfile(t *testing.T, mlMode string) string {
	t.Helper()
	_, f := readPQFixture(t)
	block, _ := pem.Decode([]byte(f.PublicKeyPEM))
	if block == nil {
		t.Fatal("fixture public_key_pem does not decode")
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": f.KeyID}, Bytes: block.Bytes})
	switch mlMode {
	case "ml-dsa":
		raw, err := base64.StdEncoding.DecodeString(f.MLPublicKey)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": f.MLKeyID}, Bytes: der})...)
	case "ed25519":
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": f.MLKeyID}, Bytes: block.Bytes})...)
	case "none":
	default:
		t.Fatalf("unknown mlMode %q", mlMode)
	}
	path := filepath.Join(t.TempDir(), "keys.pem")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustContain(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestCLIPQFixtureVerifiesAgainstTrustedKeys(t *testing.T) {
	keys := pqKeyfile(t, "ml-dsa")

	out, code := run(t, "--chain", pqFixture, "--keys", keys)
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, out)
	}
	mustContain(t, out,
		"[OK  ] Envelope signature (key_id=pq-fixture-ed25519, trusted key)",
		"[OK  ] Post-quantum co-signature (ML-DSA-65) (ml_dsa_key_id=pq-fixture-ml-dsa-65, trusted key) — this export is post-quantum signed",
		"ok: audit export verified")

	out, code = run(t, "--chain", pqFixture, "--keys", keys, "--require-signatures", "--require-ml-dsa")
	if code != 0 {
		t.Fatalf("strict exit=%d\n%s", code, out)
	}
	mustContain(t, out, "ACCEPTED (--require-ml-dsa)", "ACCEPTED (--require-signatures)")
	if strings.Contains(out, "NOT ACCEPTED") {
		t.Fatalf("NOT ACCEPTED in a passing run:\n%s", out)
	}
}

func TestCLIPQUntrustedKey(t *testing.T) {
	keys := pqKeyfile(t, "none")

	// Not a failure by default, and --require-signatures (Ed25519) is not
	// newly failed by an ML-DSA key that is not yet in the trust root.
	for _, extra := range [][]string{nil, {"--require-signatures"}} {
		out, code := run(t, append([]string{"--chain", pqFixture, "--keys", keys}, extra...)...)
		if code != 0 {
			t.Fatalf("%v: exit=%d\n%s", extra, code, out)
		}
		mustContain(t, out, "[WARN] Post-quantum co-signature (ML-DSA-65) (ml_dsa_key_id=pq-fixture-ml-dsa-65, embedded key — trust NOT externally anchored)")
	}

	out, code := run(t, "--chain", pqFixture, "--keys", keys, "--require-ml-dsa")
	if code != 1 {
		t.Fatalf("--require-ml-dsa with an embedded-key-only co-signature: exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "PQ_SIGNATURE_UNTRUSTED_KEY", "NOT ACCEPTED (--require-ml-dsa)")
}

func TestCLIPQAbsent(t *testing.T) {
	keys := archiveKeyfile(t)

	out, code := run(t, "--chain", fixtureExport, "--keys", keys)
	if code != 0 {
		t.Fatalf("absent co-signature failed by default: exit=%d\n%s", code, out)
	}
	mustContain(t, out, "[—   ] Post-quantum co-signature (ML-DSA-65) — absent: this export is NOT post-quantum signed (Ed25519 only)")

	out, code = run(t, "--chain", fixtureExport, "--keys", keys, "--require-ml-dsa")
	if code != 1 {
		t.Fatalf("--require-ml-dsa on an export without a co-signature: exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "PQ_SIGNATURE_MISSING", "NOT ACCEPTED (--require-ml-dsa)")

	// Also under --require-signatures together with --require-ml-dsa.
	if _, code := run(t, "--chain", fixtureExport, "--keys", keys, "--require-signatures", "--require-ml-dsa"); code != 1 {
		t.Fatalf("--require-signatures --require-ml-dsa on an export without a co-signature: exit=%d, want 1", code)
	}
}

func TestCLIPQJSON(t *testing.T) {
	type result struct {
		PQ       string `json:"pq_signature_integrity"`
		MLKeyID  *string
		Findings []struct {
			Code string `json:"code"`
		} `json:"findings"`
	}
	parse := func(t *testing.T, out string) (result, map[string]any) {
		t.Helper()
		var r result
		var m map[string]any
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("not JSON: %v\n%s", err, out)
		}
		_ = json.Unmarshal([]byte(out), &m)
		return r, m
	}

	out, code := run(t, "--chain", pqFixture, "--keys", pqKeyfile(t, "ml-dsa"), "--json")
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, out)
	}
	r, m := parse(t, out)
	if r.PQ != "verified" || m["ml_dsa_key_id"] != "pq-fixture-ml-dsa-65" {
		t.Fatalf("pq_signature_integrity=%q ml_dsa_key_id=%v", r.PQ, m["ml_dsa_key_id"])
	}

	out, code = run(t, "--chain", fixtureExport, "--keys", archiveKeyfile(t), "--json")
	if code != 0 {
		t.Fatalf("exit=%d\n%s", code, out)
	}
	r, m = parse(t, out)
	if r.PQ != "absent" {
		t.Fatalf("pq_signature_integrity=%q, want absent", r.PQ)
	}
	if _, ok := m["ml_dsa_key_id"]; ok {
		t.Fatal("ml_dsa_key_id emitted for an export without a co-signature")
	}

	// --require-ml-dsa records its reason as a finding, so --json carries it.
	out, code = run(t, "--chain", fixtureExport, "--keys", archiveKeyfile(t), "--json", "--require-ml-dsa")
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	r, _ = parse(t, out)
	if len(r.Findings) != 1 || r.Findings[0].Code != "PQ_SIGNATURE_MISSING" {
		t.Fatalf("findings=%+v, want exactly PQ_SIGNATURE_MISSING", r.Findings)
	}
}

func TestCLIPQRequireMLDSAArgumentErrors(t *testing.T) {
	out, code := run(t, "--chain", pqFixture, "--require-ml-dsa")
	if code != 2 || !strings.Contains(out, "--require-ml-dsa requires --keys") {
		t.Fatalf("without --keys: exit=%d\n%s", code, out)
	}

	out, code = run(t,
		"--chain", fixturePath("chain.ndjson"),
		"--keys", fixturePath("keys.pem"),
		"--require-ml-dsa")
	if code != 2 || !strings.Contains(out, "--require-ml-dsa applies only to a signed export envelope") {
		t.Fatalf("NDJSON chain: exit=%d, want 2\n%s", code, out)
	}
}

// Stripping the three ml_dsa fields breaks the Ed25519 outer signature,
// because it covered them: a downgrade is not silent.
func TestCLIPQStrippedFieldsFail(t *testing.T) {
	raw, _ := readPQFixture(t)
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ml_dsa_key_id", "ml_dsa_public_key", "ml_dsa_signature"} {
		if _, ok := env[f]; !ok {
			t.Fatalf("fixture lacks %s", f)
		}
		delete(env, f)
	}
	stripped, _ := json.Marshal(env)
	out, code := run(t, "--chain", writeTemp(t, "stripped.json", stripped), "--keys", pqKeyfile(t, "ml-dsa"))
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "ENVELOPE_SIGNATURE_INVALID", "absent: this export is NOT post-quantum signed")
}

func TestCLIPQTamperedSignatureFails(t *testing.T) {
	raw, f := readPQFixture(t)
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(env["ml_dsa_signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	sig[7] ^= 0x01
	env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
	tampered, _ := json.Marshal(env)
	if f.MLKeyID == "" {
		t.Fatal("fixture lacks ml_dsa_key_id")
	}

	out, code := run(t, "--chain", writeTemp(t, "tampered.json", tampered), "--keys", pqKeyfile(t, "ml-dsa"))
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "PQ_SIGNATURE_INVALID", "ENVELOPE_SIGNATURE_INVALID")
}

func TestCLIPQKidNamingAnEd25519KeyFails(t *testing.T) {
	out, code := run(t, "--chain", pqFixture, "--keys", pqKeyfile(t, "ed25519"))
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "PQ_SIGNATURE_INVALID", "names an Ed25519 key in --keys")
}

// A co-signature that is present but does not verify fails the run with NO
// flags, even when the Ed25519 outer signature verifies against a trusted
// key. This is the quantum-forger case: a record edited after ML-DSA signing,
// with Ed25519 re-signed.
func TestCLIPQInvalidCoSignatureFailsWithoutFlags(t *testing.T) {
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cp := "v2|org-1|ac|d1|actor|deny||fp||b|1|rh|rf|2026-11-28T00:00:00.000000Z|GENESIS"
	sum := sha256.Sum256([]byte(cp))
	eval := map[string]any{"id": "d1", "decision": "deny", "prev_hash": "", "entry_hash": hex.EncodeToString(sum[:]), "canonical_payload": cp}
	der, _ := x509.MarshalPKIXPublicKey(edPub)
	env := map[string]any{
		"version": 1, "org_id": "org-1", "key_id": "k-ed",
		"public_key_pem":    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"evaluations":       []any{eval},
		"ml_dsa_key_id":     "k-ml",
		"ml_dsa_public_key": base64.StdEncoding.EncodeToString(ml.PublicKey().Bytes()),
	}
	canon := func() []byte {
		cp := map[string]any{}
		for k, v := range env {
			if k != "signature" && k != "ml_dsa_signature" {
				cp[k] = v
			}
		}
		b, _ := json.Marshal(cp)
		c, err := jcs.CanonicalizeRaw(b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	mlSig, err := ml.Sign(nil, canon(), nil)
	if err != nil {
		t.Fatal(err)
	}
	env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(mlSig)
	env["org_id"] = "org-2" // edited after the ML-DSA signature
	withSig := func() []byte {
		cp := map[string]any{}
		for k, v := range env {
			if k != "signature" {
				cp[k] = v
			}
		}
		b, _ := json.Marshal(cp)
		c, _ := jcs.CanonicalizeRaw(b)
		return c
	}
	env["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, withSig()))
	wire, _ := json.Marshal(env)

	keys := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": "k-ed"}, Bytes: der})
	out, code := run(t, "--chain", writeTemp(t, "forged.json", wire), "--keys", writeTemp(t, "keys.pem", keys))
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	mustContain(t, out, "[OK  ] Envelope signature (key_id=k-ed, trusted key)", "PQ_SIGNATURE_INVALID", "present but INVALID")
}

// --require-ml-dsa holds for each export in --reconcile-with mode; it is never
// silently ignored there. (The disjoint pair already exits 1 on its own, as
// reconciliation_integrity=unavailable, so the finding count is the
// assertion, with a no-flag control.)
func TestCLIPQRequireMLDSAInReconcileMode(t *testing.T) {
	a, b := reconcileFixture("disjoint")
	keys := reconcileKeyfile(t, a, b)

	out, _ := run(t, "--chain", a, "--reconcile-with", b, "--keys", keys)
	if n := strings.Count(out, "PQ_SIGNATURE_MISSING"); n != 0 {
		t.Fatalf("control: PQ_SIGNATURE_MISSING reported without --require-ml-dsa\n%s", out)
	}

	out, code := run(t, "--chain", a, "--reconcile-with", b, "--keys", keys, "--require-ml-dsa")
	if code != 1 {
		t.Fatalf("exit=%d, want 1\n%s", code, out)
	}
	if n := strings.Count(out, "PQ_SIGNATURE_MISSING"); n != 2 {
		t.Fatalf("PQ_SIGNATURE_MISSING reported %d times, want once per export\n%s", n, out)
	}
}
