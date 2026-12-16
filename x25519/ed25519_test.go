package x25519

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"github.com/soypat/lcrypto/internal/lcryptotest"
)

// TestPublicFromEd25519 checks the X25519 key of an Ed25519 key equals the X25519
// public key of its clamped scalar, the first half of the SHA-512 of its seed.
func TestPublicFromEd25519(t *testing.T) {
	rand := lcryptotest.NewRand(3)
	var seed [ed25519.SeedSize]byte
	var got [ShareSize]byte
	for range 50 {
		rand.Read(seed[:])
		edPub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		h := sha512.Sum512(seed[:])
		k, err := ecdh.X25519().NewPrivateKey(h[:32])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PublicFromEd25519(got[:], edPub); err != nil {
			t.Fatal(err)
		}
		lcryptotest.Equal(t, "public key", got[:], k.PublicKey().Bytes())
	}
	if _, err := PublicFromEd25519(got[:31], make([]byte, 32)); err == nil {
		t.Error("wrote into a short buffer")
	}
	if _, err := PublicFromEd25519(got[:], make([]byte, 31)); err == nil {
		t.Error("accepted a short key")
	}
}

// TestEd25519SharedMeshCore checks both sides of a MeshCore key exchange agree.
// The key pair is MeshCore's test client, from LocalIdentity::validatePrivateKey
// in https://github.com/meshcore-dev/MeshCore/blob/main/src/Identity.cpp
func TestEd25519SharedMeshCore(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	aScalar := unhex("7065e18fd9fabb70c1ed90dca19907de698c88b709ea146eafd93d9b830c7b60")
	aPub := unhex("1ec77175b0918ed206f9ae04ec136d6d5d4315bb26305427f645b492e9350c10")
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	bPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	h := sha512.Sum512(seed)

	var a, b Exchanger
	var share, peer, s1, s2 [32]byte
	if _, err := a.ClientGenerateRekey(share[:], bytes.NewReader(aScalar)); err != nil {
		t.Fatal(err)
	}
	if allocs := testing.AllocsPerRun(5, func() {
		if _, err := PublicFromEd25519(peer[:], bPub); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Errorf("allocated %v times per run", allocs)
	}
	if _, err := a.ClientShared(s1[:], peer[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ClientGenerateRekey(share[:], bytes.NewReader(h[:32])); err != nil {
		t.Fatal(err)
	}
	if _, err := PublicFromEd25519(peer[:], aPub); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ClientShared(s2[:], peer[:]); err != nil {
		t.Fatal(err)
	}
	lcryptotest.Equal(t, "shared secret", s1[:], s2[:])
}
