package keys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func mldsaPEM(t *testing.T, kid string, pub *mldsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": kid}, Bytes: der})
}

func derPEM(kid string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"kid": kid}, Bytes: der})
}

func genMLDSA(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The hard-coded RFC 9881 prefix must be exactly what the standard library
// emits for an ML-DSA-65 SubjectPublicKeyInfo.
func TestMLDSA65SPKIPrefixMatchesStdlib(t *testing.T) {
	pub := genMLDSA(t, mldsa.MLDSA65()).PublicKey()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{}, mldsa65SPKIPrefix...), pub.Bytes()...)
	if !bytes.Equal(der, want) {
		t.Fatalf("stdlib SPKI (%d bytes) != prefix || key (%d bytes)", len(der), len(want))
	}
}

func TestParseLoadsEd25519AndMLDSA65KeysSeparately(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml := genMLDSA(t, mldsa.MLDSA65()).PublicKey()

	data := appendPEM(t, nil, "ed-1", edPub)
	data = append(data, mldsaPEM(t, "ml-1", ml)...)
	store, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if got, ok := store.PublicKey("ed-1"); !ok || !got.Equal(edPub) {
		t.Fatal("ed-1 does not resolve as Ed25519")
	}
	if got, ok := store.MLDSA65PublicKey("ml-1"); !ok || !bytes.Equal(got, ml.Bytes()) {
		t.Fatal("ml-1 does not resolve as ML-DSA-65")
	}
	// One kid, one algorithm.
	if _, ok := store.PublicKey("ml-1"); ok {
		t.Fatal("an ML-DSA kid resolved as an Ed25519 key")
	}
	if _, ok := store.MLDSA65PublicKey("ed-1"); ok {
		t.Fatal("an Ed25519 kid resolved as an ML-DSA key")
	}
	if len(store.KIDs()) != 2 {
		t.Fatalf("KIDs = %v", store.KIDs())
	}

	// The returned key is a copy: mutating it cannot change the trust store.
	got, _ := store.MLDSA65PublicKey("ml-1")
	got[0] ^= 0xff
	again, _ := store.MLDSA65PublicKey("ml-1")
	if !bytes.Equal(again, ml.Bytes()) {
		t.Fatal("MLDSA65PublicKey returned the store's own slice")
	}
}

func TestParseLoadsMLDSAOnlyFile(t *testing.T) {
	ml := genMLDSA(t, mldsa.MLDSA65()).PublicKey()
	store, err := Parse(mldsaPEM(t, "ml-1", ml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, ok := store.MLDSA65PublicKey("ml-1"); !ok {
		t.Fatal("ml-1 missing")
	}
}

func TestParseRejectsBadMLDSAKeys(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ml65 := genMLDSA(t, mldsa.MLDSA65()).PublicKey()
	der65, err := x509.MarshalPKIXPublicKey(ml65)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)

	trailing := append(append([]byte{}, der65...), 0x00)
	truncated := der65[:len(der65)-1]

	cases := map[string][]byte{
		"ML-DSA-44 key":                 mldsaPEM(t, "ml-44", genMLDSA(t, mldsa.MLDSA44()).PublicKey()),
		"ML-DSA-87 key":                 mldsaPEM(t, "ml-87", genMLDSA(t, mldsa.MLDSA87()).PublicKey()),
		"ECDSA key":                     derPEM("ec-1", ecDER),
		"ML-DSA-65 SPKI, trailing byte": derPEM("ml-1", trailing),
		"ML-DSA-65 SPKI, truncated":     derPEM("ml-1", truncated),
		"duplicate kid across algorithms": append(appendPEM(t, nil, "same", edPub),
			mldsaPEM(t, "same", ml65)...),
		"duplicate ML-DSA kid": append(mldsaPEM(t, "ml-1", ml65),
			mldsaPEM(t, "ml-1", genMLDSA(t, mldsa.MLDSA65()).PublicKey())...),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(input); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestParseMLDSA65SPKIIsStrict(t *testing.T) {
	ml := genMLDSA(t, mldsa.MLDSA65()).PublicKey()
	der, _ := x509.MarshalPKIXPublicKey(ml)
	if raw, err := parseMLDSA65SPKI(der); err != nil || !bytes.Equal(raw, ml.Bytes()) {
		t.Fatalf("control: %v", err)
	}
	// Flip one byte of the prefix at a time: every one must be refused.
	for i := range mldsa65SPKIPrefix {
		bad := append([]byte{}, der...)
		bad[i] ^= 0x01
		if _, err := parseMLDSA65SPKI(bad); err == nil {
			t.Errorf("prefix byte %d altered: accepted", i)
		}
	}
}
