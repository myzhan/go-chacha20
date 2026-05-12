package chacha20

import (
	"fmt"
	"testing"

	refchacha20 "golang.org/x/crypto/chacha20"
)

func benchmarkOurs(b *testing.B, size int) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)
	src := make([]byte, size)
	dst := make([]byte, size)
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, _ := NewUnauthenticatedCipher(key, nonce)
		c.XORKeyStream(dst, src)
	}
}

func benchmarkReference(b *testing.B, size int) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)
	src := make([]byte, size)
	dst := make([]byte, size)
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, _ := refchacha20.NewUnauthenticatedCipher(key, nonce)
		c.XORKeyStream(dst, src)
	}
}

func BenchmarkChaCha20(b *testing.B) {
	sizes := []int{64, 256, 512, 1024, 4096, 16384, 65536}
	for _, size := range sizes {
		b.Run(fmt.Sprintf("Ours/%d", size), func(b *testing.B) {
			benchmarkOurs(b, size)
		})
		b.Run(fmt.Sprintf("XCrypto/%d", size), func(b *testing.B) {
			benchmarkReference(b, size)
		})
	}
}

func BenchmarkChaCha20MultiStep(b *testing.B) {
	type testCase struct {
		step  int
		count int
	}
	cases := []testCase{
		{10, 25},
		{100, 40},
		{1000, 65},
	}

	for _, tc := range cases {
		total := tc.step * tc.count
		name := fmt.Sprintf("%dx%d", tc.step, tc.count)

		b.Run(fmt.Sprintf("Ours/%s", name), func(b *testing.B) {
			key := make([]byte, KeySize)
			nonce := make([]byte, NonceSize)
			src := make([]byte, total)
			dst := make([]byte, total)
			b.SetBytes(int64(total))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c, _ := NewUnauthenticatedCipher(key, nonce)
				for j := 0; j < total; j += tc.step {
					c.XORKeyStream(dst[j:j+tc.step], src[j:j+tc.step])
				}
			}
		})
		b.Run(fmt.Sprintf("XCrypto/%s", name), func(b *testing.B) {
			key := make([]byte, KeySize)
			nonce := make([]byte, NonceSize)
			src := make([]byte, total)
			dst := make([]byte, total)
			b.SetBytes(int64(total))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				c, _ := refchacha20.NewUnauthenticatedCipher(key, nonce)
				for j := 0; j < total; j += tc.step {
					c.XORKeyStream(dst[j:j+tc.step], src[j:j+tc.step])
				}
			}
		})
	}
}
