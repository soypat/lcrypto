// Command picosmoke exercises every lcrypto primitive so that TinyGo's
// -print-allocs reports each heap allocation site reachable from them.
package main

import (
	"github.com/soypat/lcrypto"
	"github.com/soypat/lcrypto/aesgcm"
	"github.com/soypat/lcrypto/chacha20poly1305"
	"github.com/soypat/lcrypto/ecdsa"
	"github.com/soypat/lcrypto/ed25519"
	"github.com/soypat/lcrypto/p256"
	"github.com/soypat/lcrypto/rsa"
	"github.com/soypat/lcrypto/sha256"
	"github.com/soypat/lcrypto/sha512"
	"github.com/soypat/lcrypto/x25519"
	"github.com/soypat/lcrypto/x509"
)

var (
	a  aesgcm.Cipher
	c  chacha20poly1305.Cipher
	h  sha256.Digest
	h5 sha512.Digest

	xClient, xServer x25519.Exchanger
	pClient, pServer p256.Exchanger
	verifier         ecdsa.P256Verifier
	rsaVerifier      rsa.Verifier
	modulus          [256]byte
	certVerifier     x509.Verifier
	cred             x509.Credential
	signer           ecdsa.P384Signer
	edSigner         ed25519.Signer
	edVerifier       ed25519.Verifier
	sigBuf           [ecdsa.P384SignatureMaxSize]byte
	certs            x509.Chain

	p256Alg     x509.P256Verifier
	p384Alg     x509.P384Verifier
	edAlg       x509.Ed25519Verifier
	rsaAlg      x509.RSAVerifier
	p256Signer  x509.P256Signer
	p384Signer  x509.P384Signer
	edKeySigner x509.Ed25519Signer
	algs        = [...]x509.SignatureVerifier{&p256Alg, &p384Alg, &edAlg, &rsaAlg}
	signers     = [...]x509.KeySigner{&p256Signer, &p384Signer, &edKeySigner}

	cs     [p256.ShareSize]byte
	ss     [p256.ShareSize]byte
	shared [2][p256.SharedSize]byte

	p256Key    ecdsa.P256Signer
	privateKey [32]byte
	keyDER     [160]byte
)

// counter is a deterministic entropy source; real firmware reads a TRNG.
type counter struct{ n byte }

func (r *counter) Read(b []byte) (int, error) {
	for i := range b {
		r.n++
		b[i] = r.n
	}
	return len(b), nil
}

var rand counter

func main() {
	var key [32]byte
	var nonce [12]byte
	var buf [64 + 16]byte
	a.Rekey(key[:])
	c.Rekey(key[:])
	out := a.Seal(buf[:0], nonce[:], buf[:64], nil)
	a.Open(buf[:0], nonce[:], out, nil)
	out = c.Seal(buf[:0], nonce[:], out[:64], nil)
	c.Open(buf[:0], nonce[:], out, nil)
	h.Init()
	h.Write(out)
	h5.Init384()
	h5.Write(h.Sum(buf[:0]))
	h5.Sum(buf[:0])
	h5.Zeroize()
	h.Zeroize()
	a.Zeroize()
	c.Zeroize()

	println(exchange(&xClient, &xServer), exchange(&pClient, &pServer))
	// Public key share doubles as a P-256 public key; the signature is garbage.
	println(verifier.VerifyASN1(cs[:], shared[0][:], ss[:]) == nil)
	// Odd 2048 bit modulus; the signature is garbage but runs the public key operation.
	for i := range modulus {
		modulus[i] = byte(i) | 0x81
	}
	println(rsaVerifier.VerifyPKCS1v15(modulus[:], 65537, rsa.SHA256, shared[0][:], modulus[:]) == nil,
		rsaVerifier.VerifyPSS(modulus[:], 65537, rsa.SHA256, shared[0][:], modulus[:]) == nil)
	// Garbage certificates: the chain is parsed and rejected.
	certs = x509.Chain{modulus[:], modulus[:]}
	// Roots are a pointer: boxing the slice would allocate. Configure rejects
	// the garbage roots; VerifyPeer then fails unconfigured.
	println(certVerifier.Configure(x509.VerifierConfig{Roots: &certs, Nanotime: nanotime, MaxPeerCerts: 4, Algorithms: algs[:]}) == nil)
	println(certVerifier.VerifyPeer(&certs, x509.SchemeECDSAP256SHA256, true, "example.com", modulus[:], modulus[:]) == nil)
	// Signing: the key fails to parse, but Sign is reachable; the P-384 signer signs hedged.
	println(cred.Configure(x509.CredentialConfig{Chain: &certs, Key: modulus[:], Rand: &rand, Signers: signers[:]}) == nil)
	cred.Sign(sigBuf[:], modulus[:], x509.SchemeECDSAP256SHA256)
	signer.SetKey(modulus[:48])
	n, err := signer.SignASN1(sigBuf[:], shared[0][:], &rand)
	println(n, err == nil)
	signer.Zeroize()
	edSigner.SetSeed(modulus[:ed25519.SeedSize])
	edSigner.Sign(sigBuf[:], modulus[:])
	pub, _ := edSigner.PublicKey()
	println(edVerifier.Verify(pub, modulus[:], sigBuf[:ed25519.SignatureSize]) == nil)
	edSigner.Zeroize()
	// A generated P-256 key written as SEC 1, PKCS #8 and SPKI.
	println(ecdsa.GenerateP256(&privateKey, &rand) == nil, p256Key.SetKey(privateKey[:]) == nil)
	pub, _ = p256Key.PublicKey()
	n, err = x509.MarshalSEC1PrivateKey(keyDER[:], x509.ECDSAP256, privateKey[:], pub)
	println(n, err == nil)
	n, err = x509.MarshalPKCS8PrivateKey(keyDER[:], x509.ECDSAP256, privateKey[:], pub)
	println(n, err == nil)
	n, err = x509.MarshalSubjectPublicKeyInfo(keyDER[:], x509.ECDSAP256, pub)
	println(n, err == nil)
	p256Key.Zeroize()
}

// nanotime is a fixed wall clock: 2023-11-14.
func nanotime() int64 { return 1_700_000_000e9 }

func exchange(client, server lcrypto.Exchanger) bool {
	n, err := client.ClientGenerateRekey(cs[:], &rand)
	if err != nil {
		return false
	}
	nss, nShared, err := server.ServerSharedRekey(ss[:], shared[0][:], cs[:n], &rand)
	if err != nil {
		return false
	}
	if _, err = client.ClientShared(shared[1][:], ss[:nss]); err != nil {
		return false
	}
	client.Zeroize()
	server.Zeroize()
	return string(shared[0][:nShared]) == string(shared[1][:nShared])
}
