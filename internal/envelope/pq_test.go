package envelope

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/AtlaSent/atlasent-verify/internal/jcs"
)

// ─── harness ─────────────────────────────────────────────────────────────────

// pqKeys is an in-memory key store holding Ed25519 and ML-DSA-65 keys in
// separate maps, like internal/keys.Store.
type pqKeys struct {
	ed map[string]ed25519.PublicKey
	ml map[string][]byte
}

func (k pqKeys) PublicKey(kid string) (ed25519.PublicKey, bool) {
	pk, ok := k.ed[kid]
	return pk, ok
}

func (k pqKeys) MLDSA65PublicKey(kid string) ([]byte, bool) {
	raw, ok := k.ml[kid]
	return raw, ok
}

const (
	pqEdKID = "ed-k1"
	pqMLKID = "ml-k1"
)

type pqSigner struct {
	edPriv ed25519.PrivateKey
	edPub  ed25519.PublicKey
	ml     *mldsa.PrivateKey
}

func newPQSigner(t *testing.T) *pqSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return &pqSigner{edPriv: priv, edPub: pub, ml: ml}
}

func (s *pqSigner) mlPub() []byte { return s.ml.PublicKey().Bytes() }

// trusted returns a key store trusting both of the signer's keys.
func (s *pqSigner) trusted() pqKeys {
	return pqKeys{
		ed: map[string]ed25519.PublicKey{pqEdKID: s.edPub},
		ml: map[string][]byte{pqMLKID: s.mlPub()},
	}
}

// edOnly returns a key store trusting only the Ed25519 key.
func (s *pqSigner) edOnly() pqKeys {
	return pqKeys{ed: map[string]ed25519.PublicKey{pqEdKID: s.edPub}}
}

// baseEnv is an UNSIGNED envelope with ledger-valid evaluations and the two
// non-signature ml_dsa fields.
func (s *pqSigner) baseEnv(t *testing.T) map[string]any {
	t.Helper()
	e1 := mkEval("d1", "allow", "ph1", "")
	e2 := mkEval("d2", "deny", "", e1["entry_hash"].(string))
	return map[string]any{
		"version":           1,
		"org_id":            "org-1",
		"key_id":            pqEdKID,
		"public_key_pem":    spkiPem(t, s.edPub),
		"generated_at":      "2026-11-29T00:00:00.000Z",
		"evaluations":       []any{e1, e2},
		"ml_dsa_key_id":     pqMLKID,
		"ml_dsa_public_key": base64.StdEncoding.EncodeToString(s.mlPub()),
	}
}

// canonWithout returns JCS(env minus the given keys) — the producer side.
func canonWithout(t *testing.T, env map[string]any, drop ...string) []byte {
	t.Helper()
	cp := make(map[string]any, len(env))
	for k, v := range env {
		cp[k] = v
	}
	for _, k := range drop {
		delete(cp, k)
	}
	b, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	c, err := jcs.CanonicalizeRaw(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signML sets ml_dsa_signature exactly as the producer does: pure ML-DSA-65,
// empty context, over JCS(env minus signature minus ml_dsa_signature).
func (s *pqSigner) signML(t *testing.T, env map[string]any) {
	t.Helper()
	sig, err := s.ml.Sign(nil, canonWithout(t, env, "signature", "ml_dsa_signature"), nil)
	if err != nil {
		t.Fatal(err)
	}
	env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
}

// signEd sets the Ed25519 outer signature over JCS(env minus signature),
// exactly as every export is signed today. Calling it after a tamper models an
// adversary able to forge Ed25519 — the case the co-signature exists for.
func (s *pqSigner) signEd(t *testing.T, env map[string]any) {
	t.Helper()
	env["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(s.edPriv, canonWithout(t, env, "signature")))
}

// dual returns a correctly dual-signed envelope map.
func (s *pqSigner) dual(t *testing.T) map[string]any {
	t.Helper()
	env := s.baseEnv(t)
	s.signML(t, env)
	s.signEd(t, env)
	return env
}

func toWire(t *testing.T, env map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustVerify(t *testing.T, wire []byte, keys any) *VerificationResult {
	t.Helper()
	var res *VerificationResult
	var err error
	switch k := keys.(type) {
	case nil:
		res, err = Verify(wire, nil)
	case pqKeys:
		res, err = Verify(wire, k)
	case memKeys:
		res, err = Verify(wire, k)
	default:
		t.Fatalf("unsupported key store %T", keys)
	}
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func findingCodes(res *VerificationResult) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, string(f.Code))
	}
	return out
}

const pqFixturePath = "../../testdata/pq/dual-signed-export.json"

// ─── verdicts ────────────────────────────────────────────────────────────────

func TestPQDualSignedVerifiesAgainstTrustedKeys(t *testing.T) {
	s := newPQSigner(t)
	res := mustVerify(t, toWire(t, s.dual(t)), s.trusted())

	if res.EnvelopeIntegrity != LayerValid || !res.KeyTrusted {
		t.Fatalf("envelope = %s trusted=%v, want verified/trusted; findings=%v", res.EnvelopeIntegrity, res.KeyTrusted, findingCodes(res))
	}
	if res.PQSignatureIntegrity != LayerValid {
		t.Fatalf("pq = %s, want verified; findings=%v", res.PQSignatureIntegrity, findingCodes(res))
	}
	if res.MLDSAKeyID != pqMLKID {
		t.Fatalf("ml_dsa_key_id echo = %q", res.MLDSAKeyID)
	}
	if res.LedgerIntegrity != LayerValid || !res.OK() {
		t.Fatalf("ledger=%s ok=%v findings=%v", res.LedgerIntegrity, res.OK(), findingCodes(res))
	}
	if ok, why := res.StrictOK(); !ok {
		t.Fatalf("StrictOK = false: %s", why)
	}
	if ok, why := res.EnforceMLDSARequirement(); !ok {
		t.Fatalf("EnforceMLDSARequirement = false: %s", why)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("requirement met but findings added: %v", findingCodes(res))
	}
}

func TestPQUntrustedKeyPath(t *testing.T) {
	s := newPQSigner(t)
	wire := toWire(t, s.dual(t))

	for name, keys := range map[string]any{"ed25519 key only": s.edOnly(), "no keys": nil} {
		t.Run(name, func(t *testing.T) {
			res := mustVerify(t, wire, keys)
			if res.PQSignatureIntegrity != LayerUntrustedKey {
				t.Fatalf("pq = %s, want verified_untrusted_key; findings=%v", res.PQSignatureIntegrity, findingCodes(res))
			}
			// Not a failure under normal acceptance: a warning, like the
			// Ed25519 embedded-key path.
			if !res.OK() {
				t.Fatalf("OK() = false for an untrusted-but-valid co-signature: %v", findingCodes(res))
			}
			ok, _ := res.EnforceMLDSARequirement()
			if ok || !hasCode(res, CodePQSignatureUntrustedKey) {
				t.Fatalf("--require-ml-dsa accepted an embedded-key-only co-signature; findings=%v", findingCodes(res))
			}
			if res.OK() {
				t.Fatal("OK() still true after the requirement recorded a finding")
			}
		})
	}

	// --require-signatures (StrictOK) is about the Ed25519 key only and must
	// not newly fail exports whose ML-DSA key is not yet in the trust root.
	res := mustVerify(t, wire, s.edOnly())
	if ok, why := res.StrictOK(); !ok {
		t.Fatalf("StrictOK = false with a trusted Ed25519 key and an untrusted ML-DSA key: %s", why)
	}
}

func TestPQAbsentIsNotAFailureByDefault(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	wire := buildWire(t, priv, pub, 1, "k1", "org-1",
		[]map[string]any{mkEval("d1", "allow", "ph1", "")}, nil, nil)
	res := mustVerify(t, wire, memKeys{"k1": pub})

	if res.PQSignatureIntegrity != LayerAbsent || !res.OK() {
		t.Fatalf("pq=%s ok=%v findings=%v", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
	}
	if res.MLDSAKeyID != "" {
		t.Fatalf("ml_dsa_key_id echoed for an export without one: %q", res.MLDSAKeyID)
	}
	ok, _ := res.EnforceMLDSARequirement()
	if ok || !hasCode(res, CodePQSignatureMissing) {
		t.Fatalf("--require-ml-dsa accepted an export with no co-signature; findings=%v", findingCodes(res))
	}
}

// ─── tampering ───────────────────────────────────────────────────────────────

func TestPQTamperedSignatureFails(t *testing.T) {
	s := newPQSigner(t)
	for _, reSignEd := range []bool{true, false} {
		for name, keys := range map[string]any{"trusted": s.trusted(), "embedded": s.edOnly()} {
			t.Run(name+map[bool]string{true: "/ed25519 re-signed", false: "/ed25519 not re-signed"}[reSignEd], func(t *testing.T) {
				env := s.dual(t)
				sig, _ := base64.StdEncoding.DecodeString(env["ml_dsa_signature"].(string))
				sig[100] ^= 0x01
				env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
				if reSignEd {
					s.signEd(t, env)
				}
				res := mustVerify(t, toWire(t, env), keys)

				if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) {
					t.Fatalf("pq=%s findings=%v, want invalid + PQ_SIGNATURE_INVALID", res.PQSignatureIntegrity, findingCodes(res))
				}
				if res.OK() {
					t.Fatal("OK() = true with a co-signature that does not verify")
				}
				// The Ed25519 signature covers ml_dsa_signature: tampering
				// with it alone breaks Ed25519 too. Both key stores trust the
				// Ed25519 key, so a re-signed envelope is Ed25519-valid.
				wantEd := LayerInvalid
				if reSignEd {
					wantEd = LayerValid
				}
				if res.EnvelopeIntegrity != wantEd {
					t.Fatalf("envelope = %s, want %s", res.EnvelopeIntegrity, wantEd)
				}
			})
		}
	}
}

func TestPQSignatureOverOtherBytesFails(t *testing.T) {
	s := newPQSigner(t)
	cases := map[string]func(t *testing.T, env map[string]any){
		// The pre-PQ envelope: key id and public key left out of the signed
		// bytes. They are inside them by spec.
		"ml_dsa_key_id and ml_dsa_public_key excluded": func(t *testing.T, env map[string]any) {
			msg := canonWithout(t, env, "signature", "ml_dsa_signature", "ml_dsa_key_id", "ml_dsa_public_key")
			sig, _ := s.ml.Sign(nil, msg, nil)
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
		},
		"not JCS (indented JSON)": func(t *testing.T, env map[string]any) {
			cp := map[string]any{}
			for k, v := range env {
				if k != "signature" && k != "ml_dsa_signature" {
					cp[k] = v
				}
			}
			msg, _ := json.MarshalIndent(cp, "", "  ")
			sig, _ := s.ml.Sign(nil, msg, nil)
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
		},
		"non-empty context string": func(t *testing.T, env map[string]any) {
			msg := canonWithout(t, env, "signature", "ml_dsa_signature")
			sig, _ := s.ml.Sign(nil, msg, &mldsa.Options{Context: "atlasent-export"})
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
		},
		// The threat model: an adversary who can forge Ed25519 edits a
		// record after the ML-DSA signature was made and re-signs Ed25519.
		"record changed after ML-DSA signing": func(t *testing.T, env map[string]any) {
			s.signML(t, env)
			evals := env["evaluations"].([]any)
			evals[1].(map[string]any)["decision"] = "allow"
		},
		"signed by a different ML-DSA key": func(t *testing.T, env map[string]any) {
			other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
			sig, _ := other.Sign(nil, canonWithout(t, env, "signature", "ml_dsa_signature"), nil)
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(sig)
		},
	}
	for name, mutate := range cases {
		for kname, keys := range map[string]any{"trusted": s.trusted(), "embedded": s.edOnly()} {
			t.Run(name+"/"+kname, func(t *testing.T) {
				env := s.baseEnv(t)
				mutate(t, env)
				s.signEd(t, env) // Ed25519 valid: only the co-signature is wrong
				res := mustVerify(t, toWire(t, env), keys)
				if res.EnvelopeIntegrity != LayerValid {
					t.Fatalf("setup: envelope = %s (%v)", res.EnvelopeIntegrity, findingCodes(res))
				}
				if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) || res.OK() {
					t.Fatalf("pq=%s ok=%v findings=%v, want invalid", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
				}
			})
		}
	}
}

func TestPQPartialFieldsAreIncomplete(t *testing.T) {
	s := newPQSigner(t)
	subsets := [][]string{
		{"ml_dsa_key_id"}, {"ml_dsa_public_key"}, {"ml_dsa_signature"},
		{"ml_dsa_key_id", "ml_dsa_public_key"}, {"ml_dsa_key_id", "ml_dsa_signature"},
		{"ml_dsa_public_key", "ml_dsa_signature"},
	}
	for _, keep := range subsets {
		t.Run("only "+strings.Join(keep, "+"), func(t *testing.T) {
			env := s.dual(t)
			for _, f := range pqFields {
				if !contains(keep, f) {
					delete(env, f)
				}
			}
			s.signEd(t, env)
			res := mustVerify(t, toWire(t, env), s.trusted())
			if res.EnvelopeIntegrity != LayerValid {
				t.Fatalf("setup: envelope = %s", res.EnvelopeIntegrity)
			}
			if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureIncomplete) || res.OK() {
				t.Fatalf("pq=%s ok=%v findings=%v, want invalid + PQ_SIGNATURE_INCOMPLETE", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
			}
		})
	}
	for _, f := range pqFields {
		for vname, v := range map[string]any{"null": nil, "empty": ""} {
			t.Run(f+" "+vname, func(t *testing.T) {
				env := s.dual(t)
				env[f] = v
				s.signEd(t, env)
				res := mustVerify(t, toWire(t, env), s.trusted())
				if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureIncomplete) {
					t.Fatalf("pq=%s findings=%v", res.PQSignatureIntegrity, findingCodes(res))
				}
			})
		}
		t.Run(f+" not a string", func(t *testing.T) {
			env := s.dual(t)
			env[f] = 42
			s.signEd(t, env)
			res := mustVerify(t, toWire(t, env), s.trusted())
			if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) {
				t.Fatalf("pq=%s findings=%v", res.PQSignatureIntegrity, findingCodes(res))
			}
		})
	}
}

func TestPQMalformedEncodingsAreInvalid(t *testing.T) {
	s := newPQSigner(t)
	cases := map[string]func(env map[string]any){
		"signature base64url": func(env map[string]any) {
			b, _ := base64.StdEncoding.DecodeString(env["ml_dsa_signature"].(string))
			env["ml_dsa_signature"] = base64.RawURLEncoding.EncodeToString(b)
		},
		"signature with line breaks": func(env map[string]any) {
			v := env["ml_dsa_signature"].(string)
			env["ml_dsa_signature"] = v[:64] + "\n" + v[64:]
		},
		"public key unpadded": func(env map[string]any) {
			v := env["ml_dsa_public_key"].(string)
			env["ml_dsa_public_key"] = strings.TrimRight(v, "=")
		},
		"public key 1951 bytes": func(env map[string]any) {
			env["ml_dsa_public_key"] = base64.StdEncoding.EncodeToString(s.mlPub()[:1951])
		},
		"ML-DSA-44-sized public key": func(env map[string]any) {
			env["ml_dsa_public_key"] = base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA44PublicKeySize))
		},
		"signature one byte short": func(env map[string]any) {
			b, _ := base64.StdEncoding.DecodeString(env["ml_dsa_signature"].(string))
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(b[:len(b)-1])
		},
		"ML-DSA-87-sized signature": func(env map[string]any) {
			env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA87SignatureSize))
		},
	}
	for name, mutate := range cases {
		for kname, keys := range map[string]any{"trusted": s.trusted(), "embedded": s.edOnly()} {
			t.Run(name+"/"+kname, func(t *testing.T) {
				env := s.dual(t)
				mutate(env)
				s.signEd(t, env)
				res := mustVerify(t, toWire(t, env), keys)
				if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) || res.OK() {
					t.Fatalf("pq=%s ok=%v findings=%v", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
				}
			})
		}
	}
}

// A trusted key that does not verify must never be followed by a retry against
// the embedded key: otherwise an attacker who swaps in their own
// ml_dsa_public_key and signs with it would be reported as merely untrusted.
func TestPQTrustedKeyFailureDoesNotFallBackToEmbeddedKey(t *testing.T) {
	s := newPQSigner(t)
	attacker := newPQSigner(t)
	env := s.baseEnv(t)
	env["ml_dsa_public_key"] = base64.StdEncoding.EncodeToString(attacker.mlPub())
	attacker.signML(t, env) // valid against the embedded (attacker) key
	s.signEd(t, env)

	res := mustVerify(t, toWire(t, env), s.trusted())
	if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) || res.OK() {
		t.Fatalf("pq=%s ok=%v findings=%v, want invalid", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
	}
	// Control: without the trusted key, the same envelope is internally
	// consistent, which is all the embedded-key path can say.
	if res := mustVerify(t, toWire(t, env), s.edOnly()); res.PQSignatureIntegrity != LayerUntrustedKey {
		t.Fatalf("control: pq=%s", res.PQSignatureIntegrity)
	}
}

// ─── key-type separation ─────────────────────────────────────────────────────

func TestPQKidNamingAnEd25519KeyIsInvalid(t *testing.T) {
	s := newPQSigner(t)
	for name, mlKID := range map[string]string{
		"ml_dsa_key_id equals key_id":             pqEdKID,
		"ml_dsa_key_id names another Ed25519 key": "ed-other",
	} {
		t.Run(name, func(t *testing.T) {
			env := s.baseEnv(t)
			env["ml_dsa_key_id"] = mlKID
			s.signML(t, env)
			s.signEd(t, env)
			otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
			keys := pqKeys{ed: map[string]ed25519.PublicKey{pqEdKID: s.edPub, "ed-other": otherPub}}

			res := mustVerify(t, toWire(t, env), keys)
			// The co-signature is valid against the embedded key, so the only
			// reason to refuse is the kid: an Ed25519 kid must never verify
			// an ML-DSA signature, and must not fall back to the embedded key.
			if res.PQSignatureIntegrity != LayerInvalid || !hasCode(res, CodePQSignatureInvalid) || res.OK() {
				t.Fatalf("pq=%s ok=%v findings=%v", res.PQSignatureIntegrity, res.OK(), findingCodes(res))
			}
			if res.EnvelopeIntegrity != LayerValid {
				t.Fatalf("envelope = %s", res.EnvelopeIntegrity)
			}
		})
	}
}

func TestEd25519KeyIDNamingAnMLDSAKeyIsInvalid(t *testing.T) {
	s := newPQSigner(t)
	wire := toWire(t, s.dual(t))
	// key_id resolves to an ML-DSA-65 key in the trust store: never used for
	// Ed25519 and no fallback to the embedded public_key_pem.
	keys := pqKeys{ml: map[string][]byte{pqEdKID: s.mlPub(), pqMLKID: s.mlPub()}}
	res := mustVerify(t, wire, keys)
	if res.EnvelopeIntegrity != LayerInvalid || !hasCode(res, CodeEnvelopeSignatureInvalid) || res.OK() {
		t.Fatalf("envelope=%s findings=%v", res.EnvelopeIntegrity, findingCodes(res))
	}
}

// ─── downgrade and backward compatibility ────────────────────────────────────

func TestPQStrippedFieldsBreakEd25519(t *testing.T) {
	s := newPQSigner(t)
	env := s.dual(t)
	for _, f := range pqFields {
		delete(env, f)
	}
	res := mustVerify(t, toWire(t, env), s.trusted())
	if res.EnvelopeIntegrity != LayerInvalid || !hasCode(res, CodeEnvelopeSignatureInvalid) {
		t.Fatalf("stripping the co-signature left Ed25519 %s; it must cover the ml_dsa fields", res.EnvelopeIntegrity)
	}
	if res.PQSignatureIntegrity != LayerAbsent || res.OK() {
		t.Fatalf("pq=%s ok=%v", res.PQSignatureIntegrity, res.OK())
	}
}

// oldStyleEd25519Verify is the pre-ML-DSA verifier's outer-signature check,
// reproduced: strip ONLY "signature", JCS, Ed25519.
func oldStyleEd25519Verify(t *testing.T, wire []byte, pub ed25519.PublicKey) bool {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(wire))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(m["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	delete(m, "signature")
	msg, err := jcs.Canonicalize(m)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Verify(pub, msg, sig)
}

func TestPQOldStyleVerificationAcceptsDualSigned(t *testing.T) {
	s := newPQSigner(t)
	if !oldStyleEd25519Verify(t, toWire(t, s.dual(t)), s.edPub) {
		t.Fatal("an Ed25519-only verifier rejects a dual-signed envelope")
	}

	raw, err := os.ReadFile(pqFixturePath)
	if err != nil {
		t.Fatal(err)
	}
	env, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub := parseEd25519SPKIPem(env.PublicKeyPEM)
	if pub == nil {
		t.Fatal("fixture public_key_pem does not parse")
	}
	if !oldStyleEd25519Verify(t, raw, pub) {
		t.Fatal("an Ed25519-only verifier rejects the committed dual-signed fixture")
	}
}

func TestPQCommittedFixtureVerifies(t *testing.T) {
	raw, err := os.ReadFile(pqFixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		KeyID        string `json:"key_id"`
		PublicKeyPEM string `json:"public_key_pem"`
		MLKeyID      string `json:"ml_dsa_key_id"`
		MLPub        string `json:"ml_dsa_public_key"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	mlRaw, err := base64.StdEncoding.DecodeString(f.MLPub)
	if err != nil {
		t.Fatal(err)
	}
	keys := pqKeys{
		ed: map[string]ed25519.PublicKey{f.KeyID: parseEd25519SPKIPem(f.PublicKeyPEM)},
		ml: map[string][]byte{f.MLKeyID: mlRaw},
	}
	res := mustVerify(t, raw, keys)
	if res.EnvelopeIntegrity != LayerValid || res.PQSignatureIntegrity != LayerValid || res.LedgerIntegrity != LayerValid || !res.OK() {
		t.Fatalf("envelope=%s pq=%s ledger=%s findings=%v", res.EnvelopeIntegrity, res.PQSignatureIntegrity, res.LedgerIntegrity, findingCodes(res))
	}
}

// A refused envelope (unsupported version) must still report the co-signature
// truthfully rather than as "absent".
func TestPQReportedOnVersionRefusedEnvelope(t *testing.T) {
	s := newPQSigner(t)
	env := s.baseEnv(t)
	env["version"] = 2
	s.signML(t, env)
	s.signEd(t, env)
	res := mustVerify(t, toWire(t, env), s.trusted())
	if !hasCode(res, CodeUnsupportedEnvelopeVersion) {
		t.Fatalf("setup: findings=%v", findingCodes(res))
	}
	if res.PQSignatureIntegrity == LayerAbsent {
		t.Fatal("co-signature reported absent on a refused envelope that carries one")
	}
}

func TestPQJSONShape(t *testing.T) {
	s := newPQSigner(t)
	res := mustVerify(t, toWire(t, s.dual(t)), s.edOnly())
	b, _ := json.Marshal(res)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["pq_signature_integrity"] != "verified_untrusted_key" || m["ml_dsa_key_id"] != pqMLKID {
		t.Fatalf("json: pq_signature_integrity=%v ml_dsa_key_id=%v", m["pq_signature_integrity"], m["ml_dsa_key_id"])
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	res = mustVerify(t, buildWire(t, priv, pub, 1, "k1", "org-1", nil, nil, nil), memKeys{"k1": pub})
	b, _ = json.Marshal(res)
	m = nil
	_ = json.Unmarshal(b, &m)
	if m["pq_signature_integrity"] != "absent" {
		t.Fatalf("json: pq_signature_integrity=%v, want absent", m["pq_signature_integrity"])
	}
	if _, ok := m["ml_dsa_key_id"]; ok {
		t.Fatal("json: ml_dsa_key_id emitted for an export without a co-signature")
	}
}

// ─── verifyMLDSA65 guards ────────────────────────────────────────────────────

// Regression guard for a reported toolchain bug in which mldsa.Verify returned
// nil for an uninitialized PublicKey with an empty signature. verifyMLDSA65
// must refuse every degenerate input before mldsa.Verify sees it.
func TestVerifyMLDSA65RefusesEmptySignatureAndZeroKey(t *testing.T) {
	s := newPQSigner(t)
	msg := []byte("message")
	good, err := s.ml.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyMLDSA65(s.mlPub(), msg, good); err != nil {
		t.Fatalf("control: a genuine signature fails: %v", err)
	}
	zeroKey := make([]byte, mldsa.MLDSA65PublicKeySize)
	cases := map[string][2][]byte{
		"zero key, nil signature":        {zeroKey, nil},
		"zero key, empty signature":      {zeroKey, {}},
		"zero key, zero signature":       {zeroKey, make([]byte, mldsa.MLDSA65SignatureSize)},
		"zero key, genuine signature":    {zeroKey, good},
		"nil key, genuine signature":     {nil, good},
		"empty key, empty signature":     {{}, {}},
		"real key, nil signature":        {s.mlPub(), nil},
		"real key, empty signature":      {s.mlPub(), {}},
		"real key, zero signature":       {s.mlPub(), make([]byte, mldsa.MLDSA65SignatureSize)},
		"real key, truncated signature":  {s.mlPub(), good[:len(good)-1]},
		"truncated key, real signature":  {s.mlPub()[:mldsa.MLDSA65PublicKeySize-1], good},
		"ML-DSA-44-size key, real sig":   {make([]byte, mldsa.MLDSA44PublicKeySize), good},
		"real key, ML-DSA-87-size sig":   {s.mlPub(), make([]byte, mldsa.MLDSA87SignatureSize)},
		"real key, signature with extra": {s.mlPub(), append(append([]byte{}, good...), 0)},
	}
	for name, c := range cases {
		if err := verifyMLDSA65(c[0], msg, c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The stdlib's own guard, as a canary on the toolchain itself.
	if err := mldsa.Verify(&mldsa.PublicKey{}, msg, nil, nil); err == nil {
		t.Error("toolchain: mldsa.Verify accepted an uninitialized key with an empty signature")
	}
}

func TestPQZeroKeyInEnvelopeIsInvalid(t *testing.T) {
	s := newPQSigner(t)
	env := s.dual(t)
	env["ml_dsa_public_key"] = base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA65PublicKeySize))
	s.signEd(t, env)
	res := mustVerify(t, toWire(t, env), s.edOnly())
	if res.PQSignatureIntegrity != LayerInvalid || res.OK() {
		t.Fatalf("pq=%s findings=%v", res.PQSignatureIntegrity, findingCodes(res))
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
