package releasecert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// v0.1.0's CHECKSUMS.txt certificate, exactly as the release publishes it
// (base64-wrapped PEM). It was signed before the organization rename, so its
// subject names AtlaSent-Systems-Inc.
const v010Cert = "../../testdata/release-signature/v0.1.0/CHECKSUMS.txt.pem"

func TestRealPreRenameReleaseCertificatePasses(t *testing.T) {
	raw, err := os.ReadFile(v010Cert)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cert.URIs) != 1 || !strings.HasPrefix(cert.URIs[0].String(), "https://github.com/AtlaSent-Systems-Inc/atlasent-verify/") {
		t.Fatalf("fixture is not the pre-rename certificate: %v", cert.URIs)
	}
	if err := Check(cert); err != nil {
		t.Fatalf("Check refused the real v0.1.0 certificate: %v", err)
	}

	// The same certificate as plain PEM, the form openssl and most tools write.
	plain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	cert, err = Parse(plain)
	if err != nil {
		t.Fatalf("Parse plain PEM: %v", err)
	}
	if err := Check(cert); err != nil {
		t.Fatalf("Check refused the plain-PEM form: %v", err)
	}
}

func utf8Ext(t *testing.T, oid asn1.ObjectIdentifier, v string) pkix.Extension {
	t.Helper()
	b, err := asn1.MarshalWithParams(v, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oid, Value: b}
}

// certDER returns a self-signed certificate carrying exactly exts.
func certDER(t *testing.T, exts ...pkix.Extension) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now().Add(-time.Minute),
		NotAfter:        time.Now().Add(time.Minute),
		ExtraExtensions: exts,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func certWith(t *testing.T, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(certDER(t, exts...))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckRefuses(t *testing.T) {
	issuer := utf8Ext(t, oidIssuer, Issuer)
	repo := utf8Ext(t, oidSourceRepoID, RepositoryID)
	owner := utf8Ext(t, oidSourceRepoOwnerID, OwnerID)

	if err := Check(certWith(t, issuer, repo, owner)); err != nil {
		t.Fatalf("control: a certificate with the right IDs was refused: %v", err)
	}

	cases := map[string][]pkix.Extension{
		// A repository created under the claimed old organization name.
		"another repository": {issuer, utf8Ext(t, oidSourceRepoID, "999999999"), owner},
		"another owner":      {issuer, repo, utf8Ext(t, oidSourceRepoOwnerID, "1")},
		"another issuer":     {utf8Ext(t, oidIssuer, "https://accounts.google.com"), repo, owner},
		"no repository ID":   {issuer, owner},
		"no owner ID":        {issuer, repo},
		"no issuer":          {repo, owner},
		// Fulcio's deprecated extensions carried raw bytes; these must be DER.
		"raw bytes, not a UTF8String": {issuer, {Id: oidSourceRepoID, Value: []byte(RepositoryID)}, owner},
		"ID with a suffix":            {issuer, utf8Ext(t, oidSourceRepoID, RepositoryID+"0"), owner},
	}
	for name, exts := range cases {
		if err := Check(certWith(t, exts...)); err == nil {
			t.Errorf("%s: Check accepted it", name)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	raw, err := os.ReadFile(v010Cert)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}})
	repo := utf8Ext(t, oidSourceRepoID, RepositoryID)
	twice := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER(t,
		utf8Ext(t, oidIssuer, Issuer), repo, repo, utf8Ext(t, oidSourceRepoOwnerID, OwnerID))})
	cases := map[string][]byte{
		"repository ID twice": twice,
		"empty":               nil,
		"not base64 or PEM":   []byte("not a certificate"),
		"a public key":        key,
		"two certificates":    append(append([]byte{}, plain...), plain...),
	}
	for name, in := range cases {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: Parse accepted it", name)
		}
	}
}
