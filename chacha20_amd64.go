//go:build amd64 && gc && !purego

package chacha20

import "golang.org/x/sys/cpu"

const bufSize = 512

//go:noescape
func xorKeyStreamAVX2(dst, src []byte, key *[8]uint32, nonce *[3]uint32, counter *uint32)

//go:noescape
func xorKeyStreamAVX512(dst, src []byte, key *[8]uint32, nonce *[3]uint32, counter *uint32)

// xorKeyStreamBlocksFn is set once at package init to the fastest available implementation.
// This avoids CPU feature checks in the hot path.
var xorKeyStreamBlocksFn func(c *Cipher, dst, src []byte)

func init() {
	switch {
	case cpu.X86.HasAVX512F:
		xorKeyStreamBlocksFn = (*Cipher).xorKeyStreamBlocksAVX512
	case cpu.X86.HasAVX2:
		xorKeyStreamBlocksFn = (*Cipher).xorKeyStreamBlocksAVX2
	default:
		xorKeyStreamBlocksFn = (*Cipher).xorKeyStreamBlocksGeneric
	}
}

func (c *Cipher) xorKeyStreamBlocks(dst, src []byte) {
	xorKeyStreamBlocksFn(c, dst, src)
}

func (c *Cipher) xorKeyStreamBlocksAVX2(dst, src []byte) {
	xorKeyStreamAVX2(dst, src, &c.key, &c.nonce, &c.counter)
}

func (c *Cipher) xorKeyStreamBlocksAVX512(dst, src []byte) {
	// Process 1024-byte chunks (16 blocks) with AVX-512
	if len(dst) >= 1024 {
		full := len(dst) - len(dst)%1024
		xorKeyStreamAVX512(dst[:full], src[:full], &c.key, &c.nonce, &c.counter)
		dst, src = dst[full:], src[full:]
	}
	// Remaining 512-byte chunk handled by AVX2
	if len(src) > 0 {
		xorKeyStreamAVX2(dst, src, &c.key, &c.nonce, &c.counter)
	}
}
