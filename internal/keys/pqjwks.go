package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// The published post-quantum trust root,
// keys.atlasent.io/.well-known/atlasent-pq-verifier-keys.json (schema
// atlasent-pq-verifier-keys/v1, atlasent-keys schemas/trust-root/v1), carries
// ML-DSA-65 public keys as JOSE "AKP" JWKs (draft-ietf-cose-dilithium):
// kty "AKP", alg "ML-DSA-65", pub = unpadded base64url of the raw 1952-byte
// public key. It is a separate file because verifier releases before this
// loader refuse atlasent-verifier-keys.json if it carries an active R3 key
// that is not Ed25519 (parseJWKS still does), so ML-DSA keys must never be
// published there.
//
// Acceptance mirrors parseJWKS and is fail-closed:
//
//   - The document's schema must be exactly "atlasent-pq-verifier-keys/v1".
//     Parse routes a JSON document here only when it says so; anything else
//     goes to parseJWKS unchanged.
//   - Only keys with role "R3_audit" are loaded; keys with revoked: true are
//     not loaded (a revoked key never verifies). Both are reported through
//     Skipped. A missing revoked flag is an error.
//   - A loaded key must be kty AKP, alg ML-DSA-65, with pub exactly 2603
//     characters of unpadded base64url decoding (strictly: no padding, no
//     non-zero trailing bits) to exactly 1952 bytes that decode as an
//     ML-DSA-65 public key. A malformed R3 key is an error, not a skip.
//   - Duplicate kids among loaded keys are an error, as is a document with no
//     active R3_audit key.
//   - valid_from / valid_until are not enforced, exactly as in parseJWKS: they
//     apply at signing time, which a key loader cannot see.
//   - Unknown fields are ignored, as in parseJWKS. Trailing data after the
//     document is an error.
//
// Loaded keys go only into the ML-DSA map: a kid from this file never
// resolves through PublicKey (Ed25519).

const pqJWKSSchema = "atlasent-pq-verifier-keys/v1"

// mldsa65PubB64Len is the exact unpadded base64url length of a 1952-byte
// ML-DSA-65 public key (2603 characters).
var mldsa65PubB64Len = base64.RawURLEncoding.EncodedLen(mldsa.MLDSA65PublicKeySize)

type pqJWKSDoc struct {
	Schema   *string     `json:"schema"`
	IssuedAt string      `json:"issued_at"`
	Keys     []pqJWKSKey `json:"keys"`
}

type pqJWKSKey struct {
	Kid     string `json:"kid"`
	Role    string `json:"role"`
	Kty     string `json:"kty"`
	Alg     string `json:"alg"`
	Pub     string `json:"pub"`
	Revoked *bool  `json:"revoked"`
}

// isPQJWKS reports whether data is a JSON document whose schema is exactly the
// post-quantum verifier-keys schema. Any document that does not decode, or
// names another schema, is left to parseJWKS, whose behaviour for it is
// unchanged.
func isPQJWKS(data []byte) bool {
	var head struct {
		Schema *string `json:"schema"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return false
	}
	return head.Schema != nil && *head.Schema == pqJWKSSchema
}

func parsePQJWKS(data []byte) (*Store, error) {
	var doc pqJWKSDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("keys: parse PQ JWKS: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("keys: trailing data after PQ JWKS document")
	}
	if doc.Schema == nil || *doc.Schema != pqJWKSSchema {
		return nil, fmt.Errorf("keys: PQ JWKS schema must be %q", pqJWKSSchema)
	}
	s := &Store{m: map[string]ed25519.PublicKey{}, ml: map[string][]byte{}}
	for i, k := range doc.Keys {
		if k.Kid == "" {
			return nil, fmt.Errorf("keys: PQ JWKS key %d has no kid", i)
		}
		if k.Revoked == nil {
			return nil, fmt.Errorf("keys: PQ JWKS key %q has no revoked flag", k.Kid)
		}
		if *k.Revoked {
			s.skipped = append(s.skipped, SkippedKey{k.Kid, "revoked"})
			continue
		}
		if k.Role != "R3_audit" {
			s.skipped = append(s.skipped, SkippedKey{k.Kid, "role " + k.Role + " is not R3_audit"})
			continue
		}
		if k.Kty != "AKP" || k.Alg != "ML-DSA-65" {
			return nil, fmt.Errorf("keys: PQ JWKS key %q is not an ML-DSA-65 AKP key (kty %q, alg %q)", k.Kid, k.Kty, k.Alg)
		}
		raw, err := decodeMLDSA65Pub(k.Pub)
		if err != nil {
			return nil, fmt.Errorf("keys: PQ JWKS key %q: %w", k.Kid, err)
		}
		if _, dup := s.ml[k.Kid]; dup {
			return nil, fmt.Errorf("keys: duplicate kid %q", k.Kid)
		}
		s.ml[k.Kid] = raw
	}
	if len(s.ml) == 0 {
		return nil, errors.New("keys: PQ JWKS has no active R3_audit ML-DSA-65 keys")
	}
	return s, nil
}

// decodeMLDSA65Pub decodes an AKP JWK's pub: exactly mldsa65PubB64Len
// characters of unpadded base64url (strict, so non-zero trailing bits are
// refused; the length check also refuses the CR/LF the decoder would otherwise
// skip), decoding to a 1952-byte ML-DSA-65 public key.
func decodeMLDSA65Pub(pub string) ([]byte, error) {
	if len(pub) != mldsa65PubB64Len {
		return nil, fmt.Errorf("pub is %d characters, want %d (unpadded base64url of a %d-byte ML-DSA-65 public key)",
			len(pub), mldsa65PubB64Len, mldsa.MLDSA65PublicKeySize)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pub)
	if err != nil {
		return nil, fmt.Errorf("pub is not unpadded base64url: %w", err)
	}
	if len(raw) != mldsa.MLDSA65PublicKeySize {
		return nil, fmt.Errorf("pub is %d bytes, want %d", len(raw), mldsa.MLDSA65PublicKeySize)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
		return nil, fmt.Errorf("pub does not decode as an ML-DSA-65 public key: %w", err)
	}
	return raw, nil
}
