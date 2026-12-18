package aes

import (
	"crypto/aes"
	"testing"

	"github.com/soypat/lcrypto/internal/lcryptotest"
)

func TestBlockDifferential(t *testing.T) {
	rng := lcryptotest.NewRand(1)
	var b Block
	for i := range 300 {
		key := make([]byte, 16+8*(i%3))
		var src, got, want [BlockSize]byte
		rng.Read(key)
		rng.Read(src[:])
		if err := b.Rekey(key); err != nil {
			t.Fatal(err)
		}
		block, _ := aes.NewCipher(key)
		block.Encrypt(want[:], src[:])
		b.Encrypt(&got, &src)
		lcryptotest.Equal(t, "Encrypt", got[:], want[:])
		b.Encrypt(&src, &src)
		lcryptotest.Equal(t, "Encrypt in place", src[:], want[:])
	}
}

func TestContract(t *testing.T) {
	var b Block
	var c CMAC
	var blk [BlockSize]byte
	mustPanic(t, "Encrypt", func() { b.Encrypt(&blk, &blk) })
	mustPanic(t, "MAC", func() { c.MAC(nil) })
	if b.Rekey(make([]byte, 15)) == nil || c.Rekey(make([]byte, 15)) == nil {
		t.Fatal("Rekey accepted a short key")
	}
	if !lcryptotest.IsZero(&b) || !lcryptotest.IsZero(&c) {
		t.Fatal("failed Rekey left state behind")
	}

	key := make([]byte, 16)
	msg := make([]byte, 65)
	allocs := testing.AllocsPerRun(50, func() {
		if b.Rekey(key) != nil || c.Rekey(key) != nil {
			t.Fatal("Rekey failed")
		}
		b.Encrypt(&blk, &blk)
		c.MAC(msg)
		b.Zeroize()
		c.Zeroize()
	})
	if allocs != 0 {
		t.Errorf("Rekey/Encrypt/MAC/Zeroize allocated %v times per run", allocs)
	}

	b.Rekey(key)
	c.Rekey(key)
	b.Zeroize()
	c.Zeroize()
	if !lcryptotest.IsZero(&b) || !lcryptotest.IsZero(&c) {
		t.Fatal("Zeroize left state behind")
	}
}

func TestWycheproofCMAC(t *testing.T) {
	var c CMAC
	lcryptotest.WycheproofMAC(t, "aes_cmac_test.json", c.Rekey, c.MAC)
}

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s on unkeyed value did not panic", what)
		}
	}()
	f()
}
