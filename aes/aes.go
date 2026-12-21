// Package aes implements AES block encryption and AES-CMAC (NIST SP 800-38B,
// RFC 4493) without allocating.
//
// The implementation is the Go standard library's generic (pure Go) AES and
// CMAC, ported by lcryptogen. It uses lookup tables indexed by key and data,
// so it is not constant time on CPUs with data or flash caches.
package aes

import (
	"errors"

	"github.com/soypat/lcrypto/internal/std/aes"
	"github.com/soypat/lcrypto/internal/std/gcm"
)

// BlockSize is the AES block size in bytes.
const BlockSize = aes.BlockSize

var errKeySize = errors.New("aes: key must be 16, 24 or 32 bytes")

// Block is the AES block cipher. Its zero value is unkeyed. Block is not safe
// for concurrent use.
type Block struct {
	b     aes.Block
	keyed bool
}

// Rekey installs a 16, 24 or 32 byte key. On error b is left unkeyed.
func (b *Block) Rekey(key []byte) error {
	b.Zeroize()
	if aes.InitBlock(&b.b, key) != nil {
		return errKeySize
	}
	b.keyed = true
	return nil
}

// Encrypt encrypts src into dst. They may be the same array. It panics if b is unkeyed.
func (b *Block) Encrypt(dst, src *[BlockSize]byte) {
	if !b.keyed {
		panic("aes: Encrypt before Rekey")
	}
	b.b.Encrypt(dst[:], src[:])
}

// Zeroize wipes the key schedule, leaving b unkeyed.
func (b *Block) Zeroize() { *b = Block{} }

// CMAC is AES-CMAC. Its zero value is unkeyed. CMAC is not safe for concurrent use.
type CMAC struct {
	c     gcm.CMAC
	keyed bool
}

// Rekey installs a 16, 24 or 32 byte key. On error c is left unkeyed.
func (c *CMAC) Rekey(key []byte) error {
	c.Zeroize()
	if c.c.Rekey(key) != nil {
		return errKeySize
	}
	c.keyed = true
	return nil
}

// MAC returns the 16 byte tag of m. It panics if c is unkeyed.
func (c *CMAC) MAC(m []byte) [BlockSize]byte {
	if !c.keyed {
		panic("aes: MAC before Rekey")
	}
	return c.c.MAC(m)
}

// Zeroize wipes the key and subkeys, leaving c unkeyed.
func (c *CMAC) Zeroize() { *c = CMAC{} }
