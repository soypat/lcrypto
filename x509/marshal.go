package x509

import (
	"io"

	"github.com/soypat/lcrypto/internal/std/cryptobyte"
	"github.com/soypat/lcrypto/internal/std/cryptobyte/asn1"
)

// MarshalSEC1PrivateKey writes the RFC 5915 ECPrivateKey of the private scalar
// d and uncompressed public key pub, with the curve OID, as crypto/x509's
// MarshalECPrivateKey does. alg is ECDSAP256 or ECDSAP384, and d is 32 or 48
// bytes. pub is not checked against d. If dst is too short it writes nothing
// and returns the length needed with [io.ErrShortBuffer].
func MarshalSEC1PrivateKey(dst []byte, alg PublicKeyAlgorithm, d, pub []byte) (int, error) {
	curve, size, err := checkECKey(alg, pub)
	if err != nil {
		return 0, err
	}
	if len(d) != size {
		return 0, errMarshalKey
	}
	return keyDER{keySEC1, curve, d, pub}.marshal(dst)
}

// MarshalPKCS8PrivateKey writes an RFC 5958 OneAsymmetricKey v1 that wraps the
// SEC 1 key of [MarshalSEC1PrivateKey] without its curve, which the algorithm
// identifier holds, as crypto/x509's MarshalPKCS8PrivateKey does.
func MarshalPKCS8PrivateKey(dst []byte, alg PublicKeyAlgorithm, d, pub []byte) (int, error) {
	curve, size, err := checkECKey(alg, pub)
	if err != nil {
		return 0, err
	}
	if len(d) != size {
		return 0, errMarshalKey
	}
	return keyDER{keyPKCS8, curve, d, pub}.marshal(dst)
}

// MarshalSubjectPublicKeyInfo writes the RFC 5480 SubjectPublicKeyInfo of the
// uncompressed point pub, as crypto/x509's MarshalPKIXPublicKey does. alg is
// ECDSAP256 or ECDSAP384.
func MarshalSubjectPublicKeyInfo(dst []byte, alg PublicKeyAlgorithm, pub []byte) (int, error) {
	curve, _, err := checkECKey(alg, pub)
	if err != nil {
		return 0, err
	}
	return keyDER{keySPKI, curve, nil, pub}.marshal(dst)
}

const (
	keySEC1 = iota
	keyPKCS8
	keySPKI
)

type keyDER struct {
	kind          int
	curve, d, pub []byte
}

// marshal builds once to measure and once into dst, so a short dst is not written.
func (k keyDER) marshal(dst []byte) (int, error) {
	b := cryptobyte.NewFixedBuilder(nil)
	k.build(&b)
	n, _ := b.Result()
	if n > len(dst) {
		return n, io.ErrShortBuffer
	}
	b = cryptobyte.NewFixedBuilder(dst)
	k.build(&b)
	return b.Result()
}

func (k keyDER) build(b *cryptobyte.FixedBuilder) {
	switch k.kind {
	case keySEC1:
		addECPrivateKey(b, k.curve, k.d, k.pub)
	case keyPKCS8:
		m := b.StartASN1(asn1.SEQUENCE)
		b.AddASN1Uint64(0)
		addECAlgorithm(b, k.curve)
		o := b.StartASN1(asn1.OCTET_STRING)
		addECPrivateKey(b, nil, k.d, k.pub)
		b.EndASN1(o)
		b.EndASN1(m)
	case keySPKI:
		addSPKI(b, k.curve, k.pub)
	}
}

// checkECKey returns the curve OID and scalar size of alg after checking pub.
func checkECKey(alg PublicKeyAlgorithm, pub []byte) ([]byte, int, error) {
	var curve []byte
	var size int
	switch alg {
	case ECDSAP256:
		curve, size = oidCurveP256, 32
	case ECDSAP384:
		curve, size = oidCurveP384, 48
	default:
		return nil, 0, errMarshalKey
	}
	if len(pub) != 1+2*size || pub[0] != 4 {
		return nil, 0, errMarshalKey
	}
	return curve, size, nil
}

// addECPrivateKey adds an ECPrivateKey, with parameters if curve is not nil.
func addECPrivateKey(b *cryptobyte.FixedBuilder, curve, d, pub []byte) {
	m := b.StartASN1(asn1.SEQUENCE)
	b.AddASN1Uint64(1)
	b.AddASN1(asn1.OCTET_STRING, d)
	if curve != nil {
		p := b.StartASN1(asn1.Tag(0).Constructed().ContextSpecific())
		b.AddASN1(asn1.OBJECT_IDENTIFIER, curve)
		b.EndASN1(p)
	}
	k := b.StartASN1(asn1.Tag(1).Constructed().ContextSpecific())
	b.AddASN1BitString(pub)
	b.EndASN1(k)
	b.EndASN1(m)
}

func addECAlgorithm(b *cryptobyte.FixedBuilder, curve []byte) {
	m := b.StartASN1(asn1.SEQUENCE)
	b.AddASN1(asn1.OBJECT_IDENTIFIER, oidPublicKeyECDSA)
	b.AddASN1(asn1.OBJECT_IDENTIFIER, curve)
	b.EndASN1(m)
}

func addSPKI(b *cryptobyte.FixedBuilder, curve, pub []byte) {
	m := b.StartASN1(asn1.SEQUENCE)
	addECAlgorithm(b, curve)
	b.AddASN1BitString(pub)
	b.EndASN1(m)
}
