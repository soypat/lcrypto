package cryptobyte

import (
	"io"

	"github.com/soypat/lcrypto/internal/std/cryptobyte/asn1"
)

// FixedBuilder writes DER into a caller's buffer without allocating, in place
// of upstream's Builder, which grows its buffer. Bytes past the end of the
// buffer are counted but not written, so Result reports the length needed.
// Only single byte tags are supported.
type FixedBuilder struct {
	buf []byte
	n   int
}

// NewFixedBuilder returns a FixedBuilder that writes into buf. A nil buf only
// measures.
func NewFixedBuilder(buf []byte) FixedBuilder { return FixedBuilder{buf: buf} }

// Result returns the length written, or the length needed with
// [io.ErrShortBuffer] if the buffer was too short.
func (b *FixedBuilder) Result() (int, error) {
	if b.n > len(b.buf) {
		return b.n, io.ErrShortBuffer
	}
	return b.n, nil
}

// AddBytes appends v.
func (b *FixedBuilder) AddBytes(v []byte) {
	if b.n < len(b.buf) {
		copy(b.buf[b.n:], v)
	}
	b.n += len(v)
}

// AddUint8 appends v.
func (b *FixedBuilder) AddUint8(v uint8) {
	if b.n < len(b.buf) {
		b.buf[b.n] = v
	}
	b.n++
}

// StartASN1 opens an element with tag and returns the mark that [FixedBuilder.EndASN1]
// takes to close it once its contents are added.
func (b *FixedBuilder) StartASN1(tag asn1.Tag) int {
	b.AddUint8(uint8(tag))
	b.AddUint8(0) // Length, set by EndASN1.
	return b.n
}

// EndASN1 closes the element opened at mark, moving its contents if the length
// needs the long form.
func (b *FixedBuilder) EndASN1(mark int) {
	length := b.n - mark
	if length < 0x80 {
		b.set(mark-1, uint8(length))
		return
	}
	k := 0
	for l := length; l > 0; l >>= 8 {
		k++
	}
	if mark+k < len(b.buf) {
		copy(b.buf[mark+k:], b.buf[mark:min(b.n, len(b.buf))])
	}
	b.n += k
	b.set(mark-1, 0x80|uint8(k))
	for i := range k {
		b.set(mark+i, uint8(length>>(8*(k-1-i))))
	}
}

func (b *FixedBuilder) set(i int, v uint8) {
	if i < len(b.buf) {
		b.buf[i] = v
	}
}

// AddASN1 appends an element with tag and contents v.
func (b *FixedBuilder) AddASN1(tag asn1.Tag, v []byte) {
	m := b.StartASN1(tag)
	b.AddBytes(v)
	b.EndASN1(m)
}

// AddASN1Uint64 appends an INTEGER of value v.
func (b *FixedBuilder) AddASN1Uint64(v uint64) {
	m := b.StartASN1(asn1.INTEGER)
	k := 1
	for k < 9 && v>>(8*k-1) != 0 {
		k++
	}
	for i := k - 1; i >= 0; i-- {
		if i >= 8 {
			b.AddUint8(0)
			continue
		}
		b.AddUint8(uint8(v >> (8 * i)))
	}
	b.EndASN1(m)
}

// AddASN1BitString appends a BIT STRING of the bytes v, with no unused bits.
func (b *FixedBuilder) AddASN1BitString(v []byte) {
	m := b.StartASN1(asn1.BIT_STRING)
	b.AddUint8(0)
	b.AddBytes(v)
	b.EndASN1(m)
}
