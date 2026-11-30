//go:build ignore

// Command gen produces the committed, deterministic post-quantum fixture:
//
//	testdata/pq/dual-signed-export.json  a signed export ENVELOPE carrying
//	                                     both the Ed25519 outer signature and
//	                                     the optional ML-DSA-65 co-signature
//
// It follows the nested-hybrid wire spec exactly (see
// internal/envelope/pq.go):
//
//  1. Assemble the envelope with ml_dsa_key_id and ml_dsa_public_key (standard
//     base64 of the raw 1952-byte ML-DSA-65 public key), and no signatures.
//  2. ML-DSA-65 (FIPS 204, pure, empty context) signs
//     utf8(JCS(envelope)) — that is, the envelope minus "signature" minus
//     "ml_dsa_signature". Add ml_dsa_signature (standard base64, 3309 bytes).
//  3. Ed25519 signs JCS(envelope minus "signature"), which therefore covers
//     all three ml_dsa fields. Add signature (standard base64), exactly as
//     every existing export is signed.
//
// Both keys come from FIXED, in-source 32-byte seeds. They are throwaway test
// keys, not production keys, chosen so anyone can re-run this generator and
// reproduce byte-identical output: Ed25519 is deterministic, and the ML-DSA
// signature uses SignDeterministic (FIPS 204's deterministic variant; the
// producer may use the default hedged variant, which verifies identically).
// NEVER use seeds like these for anything real.
//
// No key file is committed (.gitignore blanket-ignores *.pem). The CLI tests
// derive the trusted --keys file from the fixture's own embedded keys at test
// time, the same pattern archive_cli_test.go uses.
//
// If canonicalization or the wire shape ever drifts, the committed signatures
// stop verifying and the drift surfaces in CI rather than in a customer's
// audit.
//
// Regenerate:  go run testdata/pq/gen/main.go
//
//	(NOT `go run ./testdata/pq/gen` — the //go:build ignore tag makes the
//	 package-path form fail with "build constraints exclude all Go files")
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/AtlaSent/atlasent-verify/internal/jcs"
)

const (
	ed25519SeedHex = "6b66d2dc3e5df6451463baa58350cfbb2190663e5f99123522c9c828b6b1cb60"
	mldsaSeedHex   = "66c7220e35333b58df6703bc75d720934a04372686bb626bc68dae3d42bac374"

	edKeyID = "pq-fixture-ed25519"
	mlKeyID = "pq-fixture-ml-dsa-65"

	orgID       = "org-pq-fixture-0001"
	generatedAt = "2026-11-29T00:00:00.000Z"

	outPath = "testdata/pq/dual-signed-export.json"
)

func main() {
	edSeed := mustHex(ed25519SeedHex)
	if len(edSeed) != ed25519.SeedSize {
		fatal(fmt.Errorf("ed25519 seed is %d bytes", len(edSeed)))
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mustHex(mldsaSeedHex))
	if err != nil {
		fatal(fmt.Errorf("ml-dsa key: %w", err))
	}
	mlPub := mlPriv.PublicKey().Bytes()
	if len(mlPub) != mldsa.MLDSA65PublicKeySize {
		fatal(fmt.Errorf("ml-dsa public key is %d bytes", len(mlPub)))
	}

	e1 := evaluation("d1", "allow", "ph1", "")
	e2 := evaluation("d2", "deny", "", e1["entry_hash"].(string))

	env := map[string]any{
		"version":        1,
		"org_id":         orgID,
		"key_id":         edKeyID,
		"public_key_pem": spkiPEM(edPub),
		"generated_at":   generatedAt,
		"evaluations":    []any{e1, e2},
		"verification_events": []any{map[string]any{
			"id":                    "v1",
			"decision_id":           "d1",
			"permit_token_hash":     "ph1",
			"outcome":               "verified",
			"verified_at":           "2026-11-28T12:00:00.000Z",
			"presented_actor_id":    "svc:deploy-bot",
			"presented_action_type": "production.deploy",
			"presented_environment": "live",
		}},
		"ml_dsa_key_id":     mlKeyID,
		"ml_dsa_public_key": base64.StdEncoding.EncodeToString(mlPub),
	}

	// (2) ML-DSA-65 over JCS(envelope minus signature minus ml_dsa_signature).
	mlMsg := canon(env)
	mlSig, err := mlPriv.SignDeterministic(mlMsg, nil)
	if err != nil {
		fatal(fmt.Errorf("ml-dsa sign: %w", err))
	}
	if len(mlSig) != mldsa.MLDSA65SignatureSize {
		fatal(fmt.Errorf("ml-dsa signature is %d bytes", len(mlSig)))
	}
	env["ml_dsa_signature"] = base64.StdEncoding.EncodeToString(mlSig)

	// (3) Ed25519 over JCS(envelope minus signature): covers the ml_dsa fields.
	env["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, canon(env)))

	wire, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(outPath, append(wire, '\n'), 0o644); err != nil {
		fatal(err)
	}
	fmt.Println("wrote", outPath)
}

// evaluation builds a ledger-valid evaluations[] row: entry_hash =
// sha256(canonical_payload), with prev_hash as canonical_payload's trailing
// field (the execution_evaluations scheme internal/envelope/ledger.go checks).
func evaluation(id, decision, permit, prevHash string) map[string]any {
	prev := prevHash
	if prev == "" {
		prev = "GENESIS"
	}
	cp := "v2|" + orgID + "|ac|" + id + "|actor|" + decision + "||fp|" + permit + "|b|1|rh|rf|2026-11-28T00:00:00.000000Z|" + prev
	sum := sha256.Sum256([]byte(cp))
	return map[string]any{
		"id":                id,
		"decision":          decision,
		"permit_token_hash": permit,
		"prev_hash":         prevHash,
		"entry_hash":        hex.EncodeToString(sum[:]),
		"canonical_payload": cp,
	}
}

// canon returns JCS(env) over the marshaled form, the exact bytes the verifier
// recomputes (it decodes with UseNumber, deletes the excluded keys and
// canonicalizes).
func canon(env map[string]any) []byte {
	b, err := json.Marshal(env)
	if err != nil {
		fatal(err)
	}
	c, err := jcs.CanonicalizeRaw(b)
	if err != nil {
		fatal(err)
	}
	return c
}

func spkiPEM(pub ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fatal(err)
	}
	return b
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gen: error:", err)
	os.Exit(1)
}
