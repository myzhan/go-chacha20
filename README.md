# go-chacha20

SIMD-optimized ChaCha20/XChaCha20 stream cipher implementation in Go, with API compatibility to `golang.org/x/crypto/chacha20`.

## Features

- **AVX2**: 8 blocks (512 bytes) processed in parallel using 256-bit YMM registers
- **AVX-512**: 16 blocks (1024 bytes) processed in parallel using 512-bit ZMM registers with native `VPROLD` rotation
- **Runtime CPU detection**: automatically selects the fastest available path at package init (AVX-512 > AVX2 > generic)
- **Drop-in replacement**: same API as `golang.org/x/crypto/chacha20` (`NewUnauthenticatedCipher`, `XORKeyStream`, `SetCounter`, `HChaCha20`)
- **XChaCha20**: 24-byte nonce variant supported

## Installation

```bash
go get github.com/myzhan/go-chacha20
```

## Usage

```go
package main

import (
    "github.com/myzhan/go-chacha20"
)

func main() {
    key := make([]byte, chacha20.KeySize)       // 32 bytes
    nonce := make([]byte, chacha20.NonceSize)   // 12 bytes

    cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
    if err != nil {
        panic(err)
    }

    plaintext := []byte("hello world")
    ciphertext := make([]byte, len(plaintext))
    cipher.XORKeyStream(ciphertext, plaintext)
}
```

XChaCha20 (24-byte nonce):

```go
nonce := make([]byte, chacha20.NonceSizeX) // 24 bytes
cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
```

## Performance

Benchmarks on AMD Ryzen 7 5700G (AVX2, no AVX-512):

| Size | go-chacha20 | x/crypto | Speedup |
|------|-------------|----------|---------|
| 64B  | ~561 MB/s   | ~440 MB/s | 1.3x |
| 512B | ~1.9 GB/s   | ~750 MB/s | 2.5x |
| 1KB  | ~2.0 GB/s   | ~780 MB/s | 2.6x |
| 4KB  | ~2.0 GB/s   | ~800 MB/s | 2.5x |
| 64KB | ~2.0 GB/s   | ~800 MB/s | 2.5x |

Run benchmarks yourself:

```bash
go test -bench=. -benchmem
```

## Architecture

```
xorKeyStreamBlocks (function pointer, set at init)
    |
    +-- AVX-512 path: 16 blocks/iteration, VPROLD, 32 ZMM registers
    |       \-- remainder via AVX2
    +-- AVX2 path: 8 blocks/iteration, SIMD transpose for de-interleave
    +-- Generic path: scalar, 1 block at a time with precomputed first round
```

Dispatch is resolved once at package initialization via `golang.org/x/sys/cpu`, so the hot path has zero conditional branches for CPU feature checks.

## Compatibility

This package is a drop-in replacement for `golang.org/x/crypto/chacha20`:

```go
// Before
import "golang.org/x/crypto/chacha20"

// After
import chacha20 "github.com/myzhan/go-chacha20"
```

Exported API:
- `NewUnauthenticatedCipher(key, nonce []byte) (*Cipher, error)`
- `(*Cipher).XORKeyStream(dst, src []byte)`
- `(*Cipher).SetCounter(counter uint32)`
- `HChaCha20(key, nonce []byte) ([]byte, error)`
- Constants: `KeySize`, `NonceSize`, `NonceSizeX`

## Testing

```bash
go test -v -cover ./...
```

Tests include RFC 8439 test vectors, cross-validation against `x/crypto`, various data sizes (0-64KB), XChaCha20, counter overflow, and encrypt/decrypt round-trips.

## License

MIT
