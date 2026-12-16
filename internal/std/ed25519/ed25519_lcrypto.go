package ed25519

import "errors"

// Allocation-free entry points; upstream's return new keys and signatures.

// SetSeed sets priv from its 32 byte seed, as NewPrivateKeyFromSeed.
func (priv *PrivateKey) SetSeed(seed []byte) error {
	_, err := newPrivateKeyFromSeed(priv, seed)
	return err
}

// SetExpanded sets priv from a 64 byte expanded key, the SHA-512 of a seed. The
// seed stays zero, since it cannot be recovered.
func (priv *PrivateKey) SetExpanded(b []byte) error {
	if len(b) != sha512Size {
		return errBadExpandedLength
	}
	*priv = PrivateKey{}
	setExpanded(priv, b)
	return nil
}

var errBadExpandedLength = errors.New("ed25519: bad expanded key length")

// PublicKeyBytes returns the public key of priv.
func (priv *PrivateKey) PublicKeyBytes() *[publicKeySize]byte { return &priv.pub }

// SignTo writes the signature of message into sig, as Sign.
func (priv *PrivateKey) SignTo(sig *[signatureSize]byte, message []byte) {
	sign(sig[:], priv, message)
}

// SetBytes sets pub to the encoded public key b, as NewPublicKey.
func (pub *PublicKey) SetBytes(b []byte) error {
	_, err := newPublicKey(pub, b)
	return err
}

// Verify checks sig is pub's signature of message, as Verify.
func (pub *PublicKey) Verify(message, sig []byte) error { return verify(pub, message, sig) }
