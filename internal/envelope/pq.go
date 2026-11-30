package envelope

// Optional post-quantum co-signature on the signed export envelope.
//
// Wire contract (nested hybrid, chosen so verifiers already in customers'
// hands keep working):
//
//   - Three optional top-level fields, all present or all absent:
//     ml_dsa_key_id (string), ml_dsa_public_key (standard base64 of the raw
//     1952-byte ML-DSA-65 public key, the analogue of public_key_pem) and
//     ml_dsa_signature (standard base64 of the 3309-byte signature).
//   - ML-DSA-65 (FIPS 204, pure, empty context string) signs
//     utf8(JCS(envelope minus "signature" minus "ml_dsa_signature")). So
//     ml_dsa_key_id and ml_dsa_public_key are inside the ML-DSA-signed bytes.
//   - The producer then adds ml_dsa_signature and computes the existing
//     Ed25519 outer signature exactly as before, over JCS(envelope minus
//     "signature"), which therefore covers all three ml_dsa fields. A verifier
//     that only strips "signature" keeps verifying Ed25519 unchanged, and
//     stripping the ML-DSA fields breaks the Ed25519 signature (for as long as
//     Ed25519 itself holds).
//
// Verdicts (VerificationResult.PQSignatureIntegrity):
//
//   - absent: none of the three fields. Not a failure by default; every
//     export produced before the co-signature existed is in this state.
//   - verified: the signature verifies against an ML-DSA-65 key supplied via
//     --keys under ml_dsa_key_id.
//   - verified_untrusted_key: ml_dsa_key_id is not in --keys and the signature
//     verifies against the envelope's own ml_dsa_public_key. Internally
//     consistent, not externally anchored.
//   - invalid: present but failing, partial, malformed, or ml_dsa_key_id names
//     an Ed25519 key in --keys. Always a failure: a second signature that
//     fails is a tampering signal, never a reason to fall back to the first.

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/AtlaSent/atlasent-verify/internal/canonical"
	"github.com/AtlaSent/atlasent-verify/internal/chain"
	"github.com/AtlaSent/atlasent-verify/internal/jcs"
)

// Wire field names of the optional ML-DSA-65 co-signature.
const (
	FieldMLDSAKeyID     = "ml_dsa_key_id"
	FieldMLDSAPublicKey = "ml_dsa_public_key"
	FieldMLDSASignature = "ml_dsa_signature"
)

var pqFields = []string{FieldMLDSAKeyID, FieldMLDSAPublicKey, FieldMLDSASignature}

// MLDSAKeyStore resolves an ml_dsa_key_id to a TRUSTED raw ML-DSA-65 public key
// (1952 bytes). internal/keys.Store implements it alongside chain.KeyStore. It
// is a separate interface, consulted by type assertion on the key store Verify
// is given, so chain.KeyStore and Verify's signature stay unchanged.
type MLDSAKeyStore interface {
	MLDSA65PublicKey(kid string) ([]byte, bool)
}

// verifyPQSignature checks the optional ML-DSA-65 co-signature and returns its
// verdict. It records MLDSAKeyID on res and appends a finding for every
// invalid outcome. It is independent of the Ed25519 verdict on purpose: each
// signature is reported on its own, and a failure of either fails the run.
func verifyPQSignature(raw []byte, keys chain.KeyStore, res *VerificationResult) Layer {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		// Unreachable in practice: ParseEnvelope already decoded raw as an
		// object. Without a decode the fields' presence is unknowable, so
		// refuse rather than report "absent".
		res.AddFinding(CodePQSignatureInvalid, "", "cannot decode the envelope to look for an ML-DSA co-signature: "+err.Error())
		return LayerInvalid
	}

	var present, missing []string
	for _, f := range pqFields {
		if _, ok := top[f]; ok {
			present = append(present, f)
		} else {
			missing = append(missing, f)
		}
	}
	if len(present) == 0 {
		return LayerAbsent
	}

	// Same parser-differential hazard as the Ed25519 path: a duplicated key
	// would collapse to last-value-wins below.
	if err := canonical.CheckNoDuplicateKeys(raw); err != nil {
		res.AddFinding(CodePQSignatureInvalid, "", "envelope contains duplicate JSON object key(s): "+err.Error())
		return LayerInvalid
	}

	if len(missing) > 0 {
		res.AddFinding(CodePQSignatureIncomplete, "",
			fmt.Sprintf("ML-DSA co-signature is partial: %s present, %s missing; the three fields are all present or all absent",
				strings.Join(present, ", "), strings.Join(missing, ", ")))
		return LayerInvalid
	}

	vals := make(map[string]string, len(pqFields))
	var empty []string
	for _, f := range pqFields {
		v := bytes.TrimSpace(top[f])
		if string(v) == "null" {
			empty = append(empty, f)
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			res.AddFinding(CodePQSignatureInvalid, "", fmt.Sprintf("%s is not a JSON string", f))
			return LayerInvalid
		}
		if s == "" {
			empty = append(empty, f)
			continue
		}
		vals[f] = s
	}
	if len(empty) > 0 {
		res.AddFinding(CodePQSignatureIncomplete, "",
			fmt.Sprintf("ML-DSA co-signature is partial: %s null or empty", strings.Join(empty, ", ")))
		return LayerInvalid
	}

	kid := vals[FieldMLDSAKeyID]
	res.MLDSAKeyID = kid

	embeddedKey, err := decodeCanonicalStdBase64(vals[FieldMLDSAPublicKey])
	if err != nil {
		res.AddFinding(CodePQSignatureInvalid, "", "ml_dsa_public_key: "+err.Error())
		return LayerInvalid
	}
	if len(embeddedKey) != mldsa.MLDSA65PublicKeySize {
		res.AddFinding(CodePQSignatureInvalid, "",
			fmt.Sprintf("ml_dsa_public_key is %d bytes, want %d (ML-DSA-65)", len(embeddedKey), mldsa.MLDSA65PublicKeySize))
		return LayerInvalid
	}
	sig, err := decodeCanonicalStdBase64(vals[FieldMLDSASignature])
	if err != nil {
		res.AddFinding(CodePQSignatureInvalid, "", "ml_dsa_signature: "+err.Error())
		return LayerInvalid
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		res.AddFinding(CodePQSignatureInvalid, "",
			fmt.Sprintf("ml_dsa_signature is %d bytes, want %d (ML-DSA-65)", len(sig), mldsa.MLDSA65SignatureSize))
		return LayerInvalid
	}

	// The ML-DSA-signed bytes: JCS of the envelope with BOTH signatures
	// removed. ml_dsa_key_id and ml_dsa_public_key stay in.
	signedBytes, err := canonicalEnvelopeWithout(raw, "signature", FieldMLDSASignature)
	if err != nil {
		res.AddFinding(CodePQSignatureInvalid, "", "cannot canonicalize envelope for the ML-DSA check: "+err.Error())
		return LayerInvalid
	}

	if keys != nil {
		// Prefer an externally trusted ML-DSA-65 key resolved by kid. A
		// trusted key that does not verify is a failure, never a cue to try
		// the embedded key.
		if mks, ok := keys.(MLDSAKeyStore); ok {
			if trusted, ok := mks.MLDSA65PublicKey(kid); ok {
				if err := verifyMLDSA65(trusted, signedBytes, sig); err != nil {
					res.AddFinding(CodePQSignatureInvalid, "",
						fmt.Sprintf("ML-DSA-65 co-signature does not verify against the trusted key ml_dsa_key_id=%q: %v", kid, err))
					return LayerInvalid
				}
				return LayerValid
			}
		}
		// A kid the trust store names as an Ed25519 key is a known kid of the
		// wrong algorithm. Never verify with it, and never fall back to the
		// embedded key for it.
		if _, isEd := keys.PublicKey(kid); isEd {
			res.AddFinding(CodePQSignatureInvalid, "",
				fmt.Sprintf("ml_dsa_key_id=%q names an Ed25519 key in --keys; an Ed25519 key never verifies an ML-DSA signature", kid))
			return LayerInvalid
		}
	}

	// No trusted ML-DSA key for this kid: check internal consistency against
	// the envelope's own ml_dsa_public_key. Honest, but not anchored.
	if err := verifyMLDSA65(embeddedKey, signedBytes, sig); err != nil {
		res.AddFinding(CodePQSignatureInvalid, "",
			fmt.Sprintf("ML-DSA-65 co-signature does not verify against the envelope's embedded ml_dsa_public_key: %v", err))
		return LayerInvalid
	}
	return LayerUntrustedKey
}

// verifyMLDSA65 is the only call into mldsa.Verify in this package. It checks
// exact sizes first and builds the key with mldsa.NewPublicKey(MLDSA65(), raw)
// every time, so an uninitialized key, a wrong-size key or an empty or short
// signature never reaches mldsa.Verify. That guards against a reported
// toolchain bug in which Verify returned nil for an uninitialized PublicKey
// with an empty signature. The context string is empty (pure ML-DSA).
func verifyMLDSA65(pubRaw, message, sig []byte) error {
	if len(pubRaw) != mldsa.MLDSA65PublicKeySize {
		return fmt.Errorf("public key is %d bytes, want %d", len(pubRaw), mldsa.MLDSA65PublicKeySize)
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("signature is %d bytes, want %d", len(sig), mldsa.MLDSA65SignatureSize)
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubRaw)
	if err != nil {
		return err
	}
	if pk == nil {
		return errors.New("public key did not decode")
	}
	return mldsa.Verify(pk, message, sig, &mldsa.Options{Context: ""})
}

// canonicalEnvelopeWithout returns JCS(envelope minus the named top-level
// keys), decoding numbers exactly as verifyOuterSignature does.
func canonicalEnvelopeWithout(raw []byte, drop ...string) ([]byte, error) {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	for _, k := range drop {
		delete(m, k)
	}
	return jcs.Canonicalize(m)
}

// decodeCanonicalStdBase64 decodes padded standard base64 and refuses any
// other spelling of the same bytes (missing padding, line breaks, the URL-safe
// alphabet, non-zero trailing bits), so one value has exactly one encoding.
func decodeCanonicalStdBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not valid standard base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("not canonical padded standard base64")
	}
	return b, nil
}
