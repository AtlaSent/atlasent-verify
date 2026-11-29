// Package releasecert checks that the Fulcio certificate on an
// atlasent-verify release names this repository by GitHub's immutable IDs.
//
// A keyless signature's certificate names the repository as
// https://github.com/<owner>/<repo>, using the owner's name at signing time.
// Releases signed before the 2026-09-21 organization rename name
// AtlaSent-Systems-Inc, and a renamed organization's old name can be claimed
// by anyone. Accepting that name alone would accept a signature from whoever
// claims it. Fulcio also records the repository and owner IDs, which never
// change on a rename and which a squatter cannot reproduce. Check binds a
// certificate to those IDs; the caller still runs cosign for the signature,
// certificate chain, transparency log and identity.
package releasecert

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// The IDs GitHub reports for AtlaSent/atlasent-verify and its owner
// (GET /repos/AtlaSent/atlasent-verify: .id and .owner.id).
const (
	RepositoryID = "1287044556"
	OwnerID      = "264521874"
	Issuer       = "https://token.actions.githubusercontent.com"
)

// Fulcio certificate extensions (sigstore/fulcio docs/oid-info.md). All three
// carry a DER-encoded UTF8String.
var (
	oidIssuer            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSourceRepoID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}
	oidSourceRepoOwnerID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}
)

// Parse reads a certificate in the form a release publishes it: PEM, or PEM
// wrapped in base64 as cosign writes it.
func Parse(data []byte) (*x509.Certificate, error) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN")) {
		decoded, err := base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return nil, errors.New("certificate is neither PEM nor base64-wrapped PEM")
		}
		data = bytes.TrimSpace(decoded)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM CERTIFICATE block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block; expected exactly one certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// Check refuses a certificate unless its issuer, repository ID and owner ID
// extensions are present and equal this repository's.
func Check(cert *x509.Certificate) error {
	for _, want := range []struct {
		name  string
		oid   asn1.ObjectIdentifier
		value string
	}{
		{"OIDC issuer", oidIssuer, Issuer},
		{"source repository ID", oidSourceRepoID, RepositoryID},
		{"source repository owner ID", oidSourceRepoOwnerID, OwnerID},
	} {
		got, err := extension(cert, want.oid)
		if err != nil {
			return fmt.Errorf("%s: %w", want.name, err)
		}
		if got != want.value {
			return fmt.Errorf("%s is %q, want %q", want.name, got, want.value)
		}
	}
	return nil
}

// x509.ParseCertificate refuses a certificate that repeats an extension, so
// each OID appears at most once here.
func extension(cert *x509.Certificate, oid asn1.ObjectIdentifier) (string, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var s string
		rest, err := asn1.UnmarshalWithParams(ext.Value, &s, "utf8")
		if err != nil {
			return "", fmt.Errorf("extension %s is not a UTF8String: %w", oid, err)
		}
		if len(rest) != 0 {
			return "", fmt.Errorf("extension %s has trailing data", oid)
		}
		return s, nil
	}
	return "", fmt.Errorf("extension %s is missing", oid)
}
