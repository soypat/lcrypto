package cryptobyte

import (
	"bytes"
	stdasn1 "encoding/asn1"
	"io"
	"math"
	"math/big"
	"testing"

	"github.com/soypat/lcrypto/internal/std/cryptobyte/asn1"
)

// build runs f on a FixedBuilder over short buffers and checks each reports
// the length needed.
func build(t *testing.T, f func(b *FixedBuilder)) []byte {
	t.Helper()
	m := NewFixedBuilder(nil)
	f(&m)
	want, err := m.Result()
	if err != io.ErrShortBuffer && want != 0 {
		t.Fatalf("nil buffer: err = %v", err)
	}
	for size := range want {
		if size > 300 && size < want-300 {
			continue
		}
		b := NewFixedBuilder(make([]byte, size))
		f(&b)
		if n, err := b.Result(); n != want || err != io.ErrShortBuffer {
			t.Fatalf("size %d: Result = %d, %v, want %d", size, n, err, want)
		}
	}
	buf := make([]byte, want+3)
	b := NewFixedBuilder(buf)
	f(&b)
	n, err := b.Result()
	if n != want || err != nil {
		t.Fatalf("Result = %d, %v, want %d", n, err, want)
	}
	return buf[:n]
}

func TestFixedBuilderInteger(t *testing.T) {
	for _, v := range []uint64{0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 1 << 32, math.MaxInt64, 1 << 63, math.MaxUint64} {
		got := build(t, func(b *FixedBuilder) { b.AddASN1Uint64(v) })
		var want []byte
		if v > math.MaxInt64 {
			want, _ = stdasn1.Marshal(new(big.Int).SetUint64(v))
		} else {
			want, _ = stdasn1.Marshal(int64(v))
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%d: got %x, want %x", v, got, want)
		}
	}
}

func TestFixedBuilderNested(t *testing.T) {
	for _, size := range []int{0, 1, 0x7f, 0x80, 0xff, 0x100, 0x10000} {
		payload := bytes.Repeat([]byte{0xa5}, size)
		got := build(t, func(b *FixedBuilder) {
			m := b.StartASN1(asn1.SEQUENCE)
			b.AddASN1(asn1.OCTET_STRING, payload)
			b.AddASN1BitString(payload)
			e := b.StartASN1(asn1.Tag(1).Constructed().ContextSpecific())
			b.AddASN1Uint64(1)
			b.EndASN1(e)
			b.EndASN1(m)
		})
		want, err := stdasn1.Marshal(struct {
			O []byte
			B stdasn1.BitString
			I int `asn1:"explicit,tag:1"`
		}{payload, stdasn1.BitString{Bytes: payload, BitLength: 8 * size}, 1})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("size %d: got %x, want %x", size, got, want)
		}
	}
}

func TestFixedBuilderAllocs(t *testing.T) {
	buf := make([]byte, 512)
	payload := make([]byte, 300)
	if allocs := testing.AllocsPerRun(10, func() {
		b := NewFixedBuilder(buf)
		m := b.StartASN1(asn1.SEQUENCE)
		b.AddASN1(asn1.OCTET_STRING, payload)
		b.AddASN1Uint64(1)
		b.EndASN1(m)
	}); allocs != 0 {
		t.Errorf("allocated %v times", allocs)
	}
}
