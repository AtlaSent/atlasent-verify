// Package keys loads Ed25519 public keys for the audit-verify CLI, from either
// a PEM file or the published JWKS trust root (see jwks.go), and ML-DSA-65
// public keys from a PEM file or the published post-quantum JWKS (see
// pqjwks.go). Several files may be loaded together (LoadFiles); a kid may
// appear in only one of them. Each PEM block is expected to have:
//
//   - Type: "ATLASENT PUBLIC KEY"  (or the standard "PUBLIC KEY")
//   - Header: kid: <key_version>   (the selector matching entry.key_version)
//   - Body: the Ed25519 public key (32 bytes, DER-encoded SubjectPublicKeyInfo)
//
// A PEM file may also carry ML-DSA-65 (FIPS 204) public keys, used only to
// verify the optional post-quantum co-signature on a signed export envelope.
// Such a block is an RFC 9881 SubjectPublicKeyInfo and is parsed strictly: the
// DER must be exactly mldsa65SPKIPrefix followed by the 1952-byte key (see
// parseMLDSA65SPKI). Ed25519 and ML-DSA-65 keys are held in separate maps, and
// a kid may appear only once across both, so a kid resolves to exactly one
// algorithm: PublicKey never returns an ML-DSA key and MLDSA65PublicKey never
// returns an Ed25519 key. Verifier releases before ML-DSA support reject a PEM
// file containing an ML-DSA block, so keep ML-DSA keys in a separate file for
// anyone still running an older release.
//
// The keystore is in-memory; the file is read once at CLI startup
// per ADR-020 (no network, no DB).
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
)

// Store maps key_version → ed25519.PublicKey, and separately kid → raw
// ML-DSA-65 public key. The two maps never share a kid (Parse refuses it).
type Store struct {
	m       map[string]ed25519.PublicKey
	ml      map[string][]byte // kid → raw 1952-byte ML-DSA-65 public key
	skipped []SkippedKey
}

// mldsa65SPKIPrefix is the exact DER prefix of an RFC 9881 ML-DSA-65
// SubjectPublicKeyInfo: SEQUENCE (1970 bytes) { SEQUENCE { OID
// 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65) } BIT STRING (1953 bytes, 0 unused
// bits) }. The 1952-byte public key follows it, and nothing else may.
var mldsa65SPKIPrefix = []byte{
	0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
	0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
}

// parseMLDSA65SPKI returns the raw ML-DSA-65 public key from a DER
// SubjectPublicKeyInfo, or an error unless the DER is exactly
// mldsa65SPKIPrefix || 1952 key bytes and the key decodes under
// mldsa.NewPublicKey(mldsa.MLDSA65(), ...). ML-DSA-44 and ML-DSA-87 keys, and
// any other encoding of an ML-DSA-65 key, are refused.
func parseMLDSA65SPKI(der []byte) ([]byte, error) {
	if len(der) != len(mldsa65SPKIPrefix)+mldsa.MLDSA65PublicKeySize {
		return nil, fmt.Errorf("ML-DSA SubjectPublicKeyInfo is %d bytes, want %d (ML-DSA-65 only)",
			len(der), len(mldsa65SPKIPrefix)+mldsa.MLDSA65PublicKeySize)
	}
	if !bytes.Equal(der[:len(mldsa65SPKIPrefix)], mldsa65SPKIPrefix) {
		return nil, errors.New("ML-DSA SubjectPublicKeyInfo does not carry the exact RFC 9881 ML-DSA-65 prefix")
	}
	raw := append([]byte(nil), der[len(mldsa65SPKIPrefix):]...)
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
		return nil, fmt.Errorf("ML-DSA-65 public key does not decode: %w", err)
	}
	return raw, nil
}

// LoadFile reads a PEM file or a JWKS trust-root file and returns a Store.
func LoadFile(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("keys: read %s: %w", path, err)
	}
	return Parse(data)
}

// LoadFiles loads each path as LoadFile does and merges the results, so the
// published Ed25519 and post-quantum trust-root files (or any mix of PEM and
// JWKS files) can be used together. A single path is exactly LoadFile.
//
// A kid may appear in only one file, whether that file loaded it or skipped it
// (revoked, or not R3_audit): a kid names exactly one key of one algorithm,
// and the trust root's revocation list names keys by kid alone. Any error
// names the file it came from.
func LoadFiles(paths []string) (*Store, error) {
	switch len(paths) {
	case 0:
		return nil, errors.New("keys: no key files")
	case 1:
		return LoadFile(paths[0])
	}
	merged := &Store{m: map[string]ed25519.PublicKey{}, ml: map[string][]byte{}}
	from := map[string]string{} // kid → the file that named it
	for _, path := range paths {
		s, err := LoadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for kid := range s.namedKIDs() {
			if prev, dup := from[kid]; dup {
				return nil, fmt.Errorf("keys: kid %q appears in both %s and %s (a kid must name exactly one key)", kid, prev, path)
			}
			from[kid] = path
		}
		maps.Copy(merged.m, s.m)
		maps.Copy(merged.ml, s.ml)
		merged.skipped = append(merged.skipped, s.skipped...)
	}
	return merged, nil
}

// namedKIDs is every kid the store's source named: loaded Ed25519 and ML-DSA
// keys, and JWKS entries it skipped.
func (s *Store) namedKIDs() map[string]struct{} {
	out := map[string]struct{}{}
	for kid := range s.m {
		out[kid] = struct{}{}
	}
	for kid := range s.ml {
		out[kid] = struct{}{}
	}
	for _, k := range s.skipped {
		out[k.Kid] = struct{}{}
	}
	return out
}

// Parse reads PEM bytes, or a JWKS document (detected by a leading '{'), and
// returns a Store. A JWKS whose schema is atlasent-pq-verifier-keys/v1 is read
// by parsePQJWKS; every other JSON document by parseJWKS, unchanged.
func Parse(data []byte) (*Store, error) {
	if looksLikeJSON(data) {
		if isPQJWKS(data) {
			return parsePQJWKS(data)
		}
		return parseJWKS(data)
	}
	s := &Store{m: map[string]ed25519.PublicKey{}, ml: map[string][]byte{}}
	remaining := bytes.TrimSpace(data)
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN ")) {
			return nil, errors.New("keys: unexpected non-PEM data in trust-root file")
		}
		block, rest := pem.Decode(remaining)
		if block == nil {
			return nil, errors.New("keys: invalid PEM block")
		}
		consumed := remaining[:len(remaining)-len(rest)]
		if countPEMBeginLines(consumed) != 1 {
			return nil, errors.New("keys: malformed PEM section before a decodable block")
		}
		kidHeaders, err := countPEMHeader(consumed, "kid")
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		if kidHeaders != 1 {
			return nil, errors.New("keys: PEM block must contain exactly one 'kid' header")
		}
		remaining = bytes.TrimSpace(rest)

		if block.Type != "PUBLIC KEY" && block.Type != "ATLASENT PUBLIC KEY" {
			return nil, fmt.Errorf("keys: unsupported PEM block type %q", block.Type)
		}
		for header := range block.Headers {
			if header != "kid" {
				return nil, fmt.Errorf("keys: unsupported PEM header %q", header)
			}
		}

		kid := block.Headers["kid"]
		if kid == "" {
			return nil, fmt.Errorf("keys: PEM block missing required 'kid' header")
		}
		// One kid, one algorithm: a duplicate across the Ed25519 and ML-DSA
		// maps is as ambiguous as a duplicate within one.
		if s.hasKID(kid) {
			return nil, fmt.Errorf("keys: duplicate kid %q", kid)
		}

		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("keys: parse PKIX for kid=%s: %w", kid, err)
		}
		switch k := pub.(type) {
		case ed25519.PublicKey:
			s.m[kid] = k
		case *mldsa.PublicKey:
			raw, err := parseMLDSA65SPKI(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("keys: kid=%s: %w", kid, err)
			}
			s.ml[kid] = raw
		default:
			return nil, fmt.Errorf("keys: kid=%s is not ed25519 or ML-DSA-65", kid)
		}
	}
	if len(s.m)+len(s.ml) == 0 {
		return nil, errors.New("keys: no PEM blocks found")
	}
	return s, nil
}

func (s *Store) hasKID(kid string) bool {
	if _, ok := s.m[kid]; ok {
		return true
	}
	_, ok := s.ml[kid]
	return ok
}

// countPEMBeginLines counts PEM boundary markers only when they begin a line.
// Header values are otherwise unrestricted and may legitimately contain the
// text "-----BEGIN ".
func countPEMBeginLines(data []byte) int {
	count := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("-----BEGIN ")) {
			count++
		}
	}
	return count
}

// countPEMHeader counts exact, case-sensitive header lines in the raw PEM
// block. encoding/pem exposes headers as a map and therefore erases duplicate
// lines before Parse can inspect them; trust-root identity must be unambiguous
// on the original bytes, not merely after last-value-wins decoding.
func countPEMHeader(block []byte, wanted string) (int, error) {
	count := 0
	lines := bytes.Split(block, []byte("\n"))
	for _, line := range lines[1:] {
		line = bytes.TrimSuffix(line, []byte("\r"))
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		rawName := line[:colon]
		if !bytes.Equal(rawName, bytes.TrimSpace(rawName)) {
			return 0, fmt.Errorf("non-canonical PEM header name %q", rawName)
		}
		if string(rawName) == wanted {
			count++
		}
	}
	return count, nil
}

// PublicKey implements chain.KeyStore. It returns Ed25519 keys only: a kid
// loaded as an ML-DSA-65 key never resolves here.
func (s *Store) PublicKey(kid string) (ed25519.PublicKey, bool) {
	pk, ok := s.m[kid]
	return pk, ok
}

// MLDSA65PublicKey implements envelope.MLDSAKeyStore. It returns a copy of the
// raw 1952-byte ML-DSA-65 public key for kid; an Ed25519 kid never resolves
// here.
func (s *Store) MLDSA65PublicKey(kid string) ([]byte, bool) {
	raw, ok := s.ml[kid]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), raw...), true
}

// KIDs returns the set of loaded key versions, Ed25519 and ML-DSA-65 alike
// (sorted insertion is not preserved; for testing).
func (s *Store) KIDs() []string {
	out := make([]string, 0, len(s.m)+len(s.ml))
	for k := range s.m {
		out = append(out, k)
	}
	for k := range s.ml {
		out = append(out, k)
	}
	return out
}
