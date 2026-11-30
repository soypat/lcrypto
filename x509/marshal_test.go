package x509_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"io"
	"testing"

	lecdsa "github.com/soypat/lcrypto/ecdsa"
	lt "github.com/soypat/lcrypto/internal/lcryptotest"
	lx509 "github.com/soypat/lcrypto/x509"
)

// ecKeys returns three keys of curve and one with a leading zero byte in d,
// which crypto/x509 pads.
func ecKeys(t *testing.T, curve elliptic.Curve) []*ecdsa.PrivateKey {
	size := (curve.Params().BitSize + 7) / 8
	keys := []*ecdsa.PrivateKey{lt.ECKey(t, curve), lt.ECKey(t, curve), lt.ECKey(t, curve)}
	for range 1 << 13 {
		if k := lt.ECKey(t, curve); k.D.BitLen() <= 8*(size-1) {
			return append(keys, k)
		}
	}
	t.Fatal("no key with a leading zero byte")
	return nil
}

func TestMarshalECKeys(t *testing.T) {
	for _, c := range []struct {
		alg   lx509.PublicKeyAlgorithm
		curve elliptic.Curve
	}{
		{lx509.ECDSAP256, elliptic.P256()},
		{lx509.ECDSAP384, elliptic.P384()},
	} {
		t.Run(c.curve.Params().Name, func(t *testing.T) {
			for _, k := range ecKeys(t, c.curve) {
				size := (c.curve.Params().BitSize + 7) / 8
				d := k.D.FillBytes(make([]byte, size))
				pub, err := k.PublicKey.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				wantSEC1, err := x509.MarshalECPrivateKey(k)
				if err != nil {
					t.Fatal(err)
				}
				wantPKCS8, err := x509.MarshalPKCS8PrivateKey(k)
				if err != nil {
					t.Fatal(err)
				}
				wantSPKI, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				for _, f := range []struct {
					name    string
					marshal func(dst []byte) (int, error)
					want    []byte
				}{
					{"SEC1", func(dst []byte) (int, error) { return lx509.MarshalSEC1PrivateKey(dst, c.alg, d, pub) }, wantSEC1},
					{"PKCS8", func(dst []byte) (int, error) { return lx509.MarshalPKCS8PrivateKey(dst, c.alg, d, pub) }, wantPKCS8},
					{"SPKI", func(dst []byte) (int, error) { return lx509.MarshalSubjectPublicKeyInfo(dst, c.alg, pub) }, wantSPKI},
				} {
					dst := make([]byte, 256)
					n, err := f.marshal(dst)
					if err != nil {
						t.Fatalf("%s: %v", f.name, err)
					}
					lt.Equal(t, f.name, dst[:n], f.want)

					short := bytes.Repeat([]byte{0xee}, n-1)
					if m, err := f.marshal(short); m != n || err != io.ErrShortBuffer {
						t.Errorf("%s short: %d, %v", f.name, m, err)
					}
					if !bytes.Equal(short, bytes.Repeat([]byte{0xee}, n-1)) {
						t.Errorf("%s short: dst written", f.name)
					}
					if allocs := testing.AllocsPerRun(10, func() { f.marshal(dst) }); allocs != 0 {
						t.Errorf("%s allocated %v times", f.name, allocs)
					}
					if f.name == "SPKI" {
						continue
					}
					leaf := lt.NewCert(t, lt.Template("leaf", false), k, nil)
					cred := &lx509.Credential{}
					if err := cred.Configure(lx509.CredentialConfig{Signers: allSigners(), Chain: lt.Chain{leaf.DER}, Key: dst[:n]}); err != nil {
						t.Errorf("%s: Configure: %v", f.name, err)
					}
				}
			}
		})
	}
}

func TestMarshalECKeyArgs(t *testing.T) {
	k := lt.ECKey(t, elliptic.P256())
	d := k.D.FillBytes(make([]byte, 32))
	pub, _ := k.PublicKey.Bytes()
	dst := make([]byte, 256)
	for _, c := range []struct {
		name   string
		alg    lx509.PublicKeyAlgorithm
		d, pub []byte
	}{
		{"Ed25519", lx509.Ed25519, d, pub},
		{"P-384 sizes", lx509.ECDSAP384, d, pub},
		{"short d", lx509.ECDSAP256, d[1:], pub},
		{"nil d", lx509.ECDSAP256, nil, pub},
		{"compressed", lx509.ECDSAP256, d, append([]byte{2}, pub[1:33]...)},
		{"not uncompressed", lx509.ECDSAP256, d, append([]byte{5}, pub[1:]...)},
	} {
		if _, err := lx509.MarshalSEC1PrivateKey(dst, c.alg, c.d, c.pub); err == nil {
			t.Errorf("%s: SEC1 accepted", c.name)
		}
		if _, err := lx509.MarshalPKCS8PrivateKey(dst, c.alg, c.d, c.pub); err == nil {
			t.Errorf("%s: PKCS8 accepted", c.name)
		}
		if c.name != "short d" && c.name != "nil d" {
			if _, err := lx509.MarshalSubjectPublicKeyInfo(dst, c.alg, c.pub); err == nil {
				t.Errorf("%s: SPKI accepted", c.name)
			}
		}
	}
}

// TestGeneratedKeyDER configures a Credential with a generated P-256 key
// written as SEC 1, for a certificate crypto/x509 issues for its public key.
func TestGeneratedKeyDER(t *testing.T) {
	var d [32]byte
	if err := lecdsa.GenerateP256(&d, lt.NewRand(3)); err != nil {
		t.Fatal(err)
	}
	var s lecdsa.P256Signer
	if err := s.SetKey(d[:]); err != nil {
		t.Fatal(err)
	}
	pub, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	der := make([]byte, 256)
	n, err := lx509.MarshalSEC1PrivateKey(der, lx509.ECDSAP256, d[:], pub)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParseECPrivateKey(der[:n])
	if err != nil {
		t.Fatal(err)
	}
	leaf := lt.NewCert(t, lt.Template("leaf", false), key, nil)
	cred := &lx509.Credential{}
	if err := cred.Configure(lx509.CredentialConfig{Signers: allSigners(), Chain: lt.Chain{leaf.DER}, Key: der[:n]}); err != nil {
		t.Fatal(err)
	}
}
