package chacha20

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	refchacha20 "golang.org/x/crypto/chacha20"
)

// RFC 8439 test vector
var rfc8439TestVector = struct {
	key     string
	nonce   string
	counter uint32
	input   string
	output  string
}{
	key:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
	nonce:   "000000000000004a00000000",
	counter: 1,
	input:   "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
	output:  "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
}

// Test vectors from x/crypto
type testCase struct {
	nonce  string
	key    string
	input  string
	output string
}

var testVectors = []testCase{
	{
		nonce:  "c047548266b7c370d33566a2425cbf30d82d1eaf5294109e",
		key:    "9d23bd4149cb979ccf3c5c94dd217e9808cb0e50cd0f67812235eaaf601d6232",
		input:  "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
		output: "a21209096594de8c5667b1d13ad93f744106d054df210e4782cd396fec692d3515a20bf351eec011a92c367888bc464c32f0807acd6c203a247e0db854148468e9f96bee4cf718d68d5f637cbd5a376457788e6fae90fc31097cfc",
	},
	{
		nonce:  "404142434445464748494a4b4c4d4e4f5051525354555658",
		key:    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
		input:  "5468652064686f6c65202870726f6e6f756e6365642022646f6c65222920697320616c736f206b6e6f776e2061732074686520417369617469632077696c6420646f672c2072656420646f672c20616e642077686973746c696e6720646f672e2049742069732061626f7574207468652073697a65206f662061204765726d616e20736865706865726420627574206c6f6f6b73206d6f7265206c696b652061206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c757369766520616e6420736b696c6c6564206a756d70657220697320636c6173736966696564207769746820776f6c7665732c20636f796f7465732c206a61636b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d69632066616d696c792043616e696461652e",
		output: "4559abba4e48c16102e8bb2c05e6947f50a786de162f9b0b7e592a9b53d0d4e98d8d6410d540a1a6375b26d80dace4fab52384c731acbf16a5923c0c48d3575d4d0d2c673b666faa731061277701093a6bf7a158a8864292a41c48e3a9b4c0daece0f8d98d0d7e05b37a307bbb66333164ec9e1b24ea0d6c3ffddcec4f68e7443056193a03c810e11344ca06d8ed8a2bfb1e8d48cfa6bc0eb4e2464b748142407c9f431aee769960e15ba8b96890466ef2457599852385c661f752ce20f9da0c09ab6b19df74e76a95967446f8d0fd415e7bee2a12a114c20eb5292ae7a349ae577820d5520a1f3fb62a17ce6a7e68fa7c79111d8860920bc048ef43fe84486ccb87c25f0ae045f0cce1e7989a9aa220a28bdd4827e751a24a6d5c62d790a66393b93111c1a55dd7421a10184974c7c5",
	},
	{
		nonce:  "1733d194b3a2b6063600fe3f",
		key:    "b6a3a89de64abf3aae9cf1a207c768101e80e472925d16ce8f02e761573dac82",
		input:  "",
		output: "",
	},
	{
		nonce:  "ddfa69041ecc3feeb077cf45",
		key:    "2be077349f80bf45faa1f427e81d90dbdc90a1d8d4212c1dacf2bd870000bfdf",
		input:  "23dbad0780",
		output: "415a3e498d",
	},
	{
		nonce:  "496b2a516daff98da5a23653",
		key:    "254c12e973a3d14fbbf7457964f0d5ee5d18c42913cf9a3c67a3944c532c2c7c",
		input:  "f518831fab69c054a6",
		output: "cfe40f63f81391484b",
	},
	{
		nonce:  "9e7a69ca17672f6b209285b7",
		key:    "205082fc0b41a45cd085527d9d1c0a16410b47152a743436faa74ae67ae60bca",
		input:  "805fad1d62951537aeed9859",
		output: "47bd303f93c3ce04bce44710",
	},
	{
		nonce:  "b33dedcd7f0a77359bdeae06",
		key:    "ef2d6344a720e4a58f2ac10f159ab76314e37d3316bf2fb857bc043127927c67",
		input:  "f4e8a7577affb841cf48392cf5df",
		output: "f445c0fb7e3d5bfdab47090ddee6",
	},
	{
		nonce:  "b1508a348092cc4ace14608d",
		key:    "a831bd347ef40828f9198b9d8396f54d48435831454aa734a274e10ddcc7d429",
		input:  "1179b71ec4dc34bd812f742b5a0b27",
		output: "cc7f80f333c647d6e592e4f7ecc834",
	},
	{
		nonce:  "034775c821c58891a6e88cac",
		key:    "ed793ce92b1689ce66836a117f65dcec981dc85b522f5dffbb3e1f172f3f7750",
		input:  "7bd94943d55392d0311c413ac755ce0347872ba3",
		output: "c43665de15136af232675d9d5dbbeca77f3c542a",
	},
	{
		nonce:  "cb55869aa56e9d6e5e70ad5d",
		key:    "b3d542358ffd7b1ff8ab3810ece814729356d0edbd63e66006d5e5e8a223a9ee",
		input:  "1505f669acc5ad9aaa0e993ba8c24e744d13655e1f",
		output: "26cad1ccf4cf4c49b267ab7be10bc2ffa3ba66bc86",
	},
}

func hexDecode(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("cannot decode %q: %v", s, err))
	}
	return b
}

// TestRFC8439Vector tests against the RFC 8439 test vector
func TestRFC8439Vector(t *testing.T) {
	key := hexDecode(rfc8439TestVector.key)
	nonce := hexDecode(rfc8439TestVector.nonce)
	input := hexDecode(rfc8439TestVector.input)
	expected := hexDecode(rfc8439TestVector.output)

	c, err := NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	c.SetCounter(rfc8439TestVector.counter)

	output := make([]byte, len(input))
	c.XORKeyStream(output, input)

	if !bytes.Equal(output, expected) {
		t.Errorf("RFC 8439 test vector failed\ngot:  %x\nwant: %x", output, expected)
	}
}

// TestNoOverlap tests with input and output in different buffers.
func TestNoOverlap(t *testing.T) {
	for i, tc := range testVectors {
		s, err := NewUnauthenticatedCipher(hexDecode(tc.key), hexDecode(tc.nonce))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		input := hexDecode(tc.input)
		output := make([]byte, len(input))
		s.XORKeyStream(output, input)
		got := hex.EncodeToString(output)
		if got != tc.output {
			t.Errorf("vector %d (len=%d): got %q, want %q", i, len(input), got, tc.output)
		}
	}
}

// TestOverlap tests with input and output overlapping entirely.
func TestOverlap(t *testing.T) {
	for i, tc := range testVectors {
		s, err := NewUnauthenticatedCipher(hexDecode(tc.key), hexDecode(tc.nonce))
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		data := hexDecode(tc.input)
		s.XORKeyStream(data, data)
		got := hex.EncodeToString(data)
		if got != tc.output {
			t.Errorf("vector %d (len=%d): got %q, want %q", i, len(data), got, tc.output)
		}
	}
}

// TestUnaligned tests with various source and destination offsets.
func TestUnaligned(t *testing.T) {
	const max = 8
	for i, tc := range testVectors {
		data := hexDecode(tc.input)
		input := make([]byte, len(data)+max)
		output := make([]byte, len(data)+max)
		for si := 0; si < max; si++ {
			for di := 0; di < max; di++ {
				s, _ := NewUnauthenticatedCipher(hexDecode(tc.key), hexDecode(tc.nonce))
				in := input[si : si+len(data)]
				out := output[di : di+len(data)]
				copy(in, data)
				s.XORKeyStream(out, in)
				got := hex.EncodeToString(out)
				if got != tc.output {
					t.Errorf("vector %d (len=%d, srcOff=%d, dstOff=%d): got %q, want %q",
						i, len(data), si, di, got, tc.output)
				}
			}
		}
	}
}

// TestStep tests calling XORKeyStream multiple times with various step sizes.
func TestStep(t *testing.T) {
	steps := []int{1, 3, 4, 7, 8, 17, 24, 30, 64, 256}
	for i, tc := range testVectors {
		for _, step := range steps {
			s, _ := NewUnauthenticatedCipher(hexDecode(tc.key), hexDecode(tc.nonce))
			input := hexDecode(tc.input)
			output := make([]byte, len(input))

			for j := 0; j < len(input); j += step {
				end := j + step
				if end > len(input) {
					end = len(input)
				}
				s.XORKeyStream(output[j:end], input[j:end])
			}

			got := hex.EncodeToString(output)
			if got != tc.output {
				t.Errorf("vector %d (len=%d, step=%d): got %q, want %q",
					i, len(input), step, got, tc.output)
			}
		}
	}
}

// TestSetCounter tests the SetCounter functionality.
func TestSetCounter(t *testing.T) {
	newCipher := func() *Cipher {
		s, _ := NewUnauthenticatedCipher(make([]byte, KeySize), make([]byte, NonceSize))
		return s
	}
	s := newCipher()
	src := bytes.Repeat([]byte("test"), 32) // two 64-byte blocks
	dst1 := make([]byte, len(src))
	s.XORKeyStream(dst1, src)

	// Advance counter to 1 and xor second block
	s = newCipher()
	s.SetCounter(1)
	dst2 := make([]byte, len(src))
	s.XORKeyStream(dst2[64:], src[64:])
	if !bytes.Equal(dst1[64:], dst2[64:]) {
		t.Error("failed to produce identical output using SetCounter")
	}

	// Test again with unaligned blocks
	s = newCipher()
	s.XORKeyStream(dst1[:70], src[:70])
	s = newCipher()
	s.XORKeyStream([]byte{0}, []byte{0})
	s.SetCounter(1)
	s.XORKeyStream(dst2[64:70], src[64:70])
	if !bytes.Equal(dst1[64:70], dst2[64:70]) {
		t.Error("SetCounter did not reset buffer")
	}

	// Advancing to a lower counter value should cause a panic
	panics := func(fn func()) (p bool) {
		defer func() { p = recover() != nil }()
		fn()
		return
	}
	if !panics(func() { s.SetCounter(0) }) {
		t.Error("counter decreasing should trigger a panic")
	}
}

// TestLastBlock tests behavior at counter overflow boundary.
func TestLastBlock(t *testing.T) {
	panics := func(fn func()) (p bool) {
		defer func() { p = recover() != nil }()
		fn()
		return
	}

	checkLastBlock := func(b []byte) {
		t.Helper()
		lastBlock := "ace4cd09e294d1912d4ad205d06f95d9c2f2bfcf453e8753f128765b62215f4d" +
			"92c74f2f626c6a640c0b1284d839ec81f1696281dafc3e684593937023b58b1d"
		if got := hex.EncodeToString(b); got != lastBlock {
			t.Errorf("wrong output for the last block, got %q, want %q", got, lastBlock)
		}
	}

	// Setting the counter to 0xffffffff and crypting multiple blocks should panic
	s, _ := NewUnauthenticatedCipher(make([]byte, KeySize), make([]byte, NonceSize))
	s.SetCounter(0xffffffff)
	blocks := make([]byte, blockSize*2)
	if !panics(func() { s.XORKeyStream(blocks, blocks) }) {
		t.Error("crypting multiple blocks should trigger a panic")
	}

	// Setting counter to 0xffffffff - 1 and crypting two blocks should not panic
	s, _ = NewUnauthenticatedCipher(make([]byte, KeySize), make([]byte, NonceSize))
	s.SetCounter(0xffffffff - 1)
	if panics(func() { s.XORKeyStream(blocks, blocks) }) {
		t.Error("crypting the last blocks should not trigger a panic")
	}
	checkLastBlock(blocks[blockSize:])

	// Once all keystream is spent, setting counter should panic
	if !panics(func() { s.SetCounter(0xffffffff) }) {
		t.Error("setting the counter after overflow should trigger a panic")
	}
	// Crypting a subsequent block should panic
	block := make([]byte, blockSize)
	if !panics(func() { s.XORKeyStream(block, block) }) {
		t.Error("crypting after overflow should trigger a panic")
	}

	// If we crypt less than a full block, we can crypt the rest without panicking
	s, _ = NewUnauthenticatedCipher(make([]byte, KeySize), make([]byte, NonceSize))
	s.SetCounter(0xffffffff)
	if panics(func() { s.XORKeyStream(block[:7], block[:7]) }) {
		t.Error("crypting part of the last block should not trigger a panic")
	}
	if panics(func() { s.XORKeyStream(block[7:], block[7:]) }) {
		t.Error("crypting part of the last block should not trigger a panic")
	}
	checkLastBlock(block)
	if !panics(func() { s.XORKeyStream(block[:1], block[:1]) }) {
		t.Error("crypting after overflow should trigger a panic")
	}
}

// TestHChaCha20 tests the HChaCha20 function.
func TestHChaCha20(t *testing.T) {
	// From draft-irtf-cfrg-xchacha-00, Section 2.2.1.
	key := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	nonce := []byte{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
		0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27}
	expected := []byte{0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe,
		0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73,
		0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53,
		0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc}
	result, err := HChaCha20(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, result) {
		t.Errorf("HChaCha20: want %x, got %x", expected, result)
	}
}

// TestAgainstReference tests our implementation against golang.org/x/crypto/chacha20
// for correctness across various input sizes.
func TestAgainstReference(t *testing.T) {
	sizes := []int{0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 65, 127, 128,
		255, 256, 511, 512, 513, 1023, 1024, 4096, 8192, 65536}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			key := make([]byte, KeySize)
			nonce := make([]byte, NonceSize)
			rand.Read(key)
			rand.Read(nonce)

			input := make([]byte, size)
			rand.Read(input)

			// Our implementation
			ourCipher, err := NewUnauthenticatedCipher(key, nonce)
			if err != nil {
				t.Fatal(err)
			}
			ourOutput := make([]byte, size)
			ourCipher.XORKeyStream(ourOutput, input)

			// Reference implementation
			refCipher, err := refchacha20.NewUnauthenticatedCipher(key, nonce)
			if err != nil {
				t.Fatal(err)
			}
			refOutput := make([]byte, size)
			refCipher.XORKeyStream(refOutput, input)

			if !bytes.Equal(ourOutput, refOutput) {
				t.Errorf("size %d: output mismatch with reference implementation", size)
				if size <= 128 {
					t.Errorf("  got:  %x", ourOutput)
					t.Errorf("  want: %x", refOutput)
				} else {
					// Find first differing byte
					for i := range ourOutput {
						if ourOutput[i] != refOutput[i] {
							t.Errorf("  first diff at byte %d: got %02x, want %02x", i, ourOutput[i], refOutput[i])
							break
						}
					}
				}
			}
		})
	}
}

// TestXChaCha20AgainstReference tests XChaCha20 (24-byte nonce) against reference.
func TestXChaCha20AgainstReference(t *testing.T) {
	sizes := []int{64, 128, 256, 512, 1024, 4096}

	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			key := make([]byte, KeySize)
			nonce := make([]byte, NonceSizeX)
			rand.Read(key)
			rand.Read(nonce)

			input := make([]byte, size)
			rand.Read(input)

			ourCipher, err := NewUnauthenticatedCipher(key, nonce)
			if err != nil {
				t.Fatal(err)
			}
			ourOutput := make([]byte, size)
			ourCipher.XORKeyStream(ourOutput, input)

			refCipher, err := refchacha20.NewUnauthenticatedCipher(key, nonce)
			if err != nil {
				t.Fatal(err)
			}
			refOutput := make([]byte, size)
			refCipher.XORKeyStream(refOutput, input)

			if !bytes.Equal(ourOutput, refOutput) {
				t.Errorf("XChaCha20 size %d: output mismatch with reference", size)
			}
		})
	}
}

// TestKeyStream tests generating keystream (XORing with zeros).
func TestKeyStream(t *testing.T) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range nonce {
		nonce[i] = byte(i)
	}

	sizes := []int{64, 128, 256, 512, 1024}
	for _, size := range sizes {
		input := make([]byte, size)

		ourCipher, _ := NewUnauthenticatedCipher(key, nonce)
		ourOutput := make([]byte, size)
		ourCipher.XORKeyStream(ourOutput, input)

		refCipher, _ := refchacha20.NewUnauthenticatedCipher(key, nonce)
		refOutput := make([]byte, size)
		refCipher.XORKeyStream(refOutput, input)

		if !bytes.Equal(ourOutput, refOutput) {
			t.Errorf("keystream size %d: mismatch", size)
		}
	}
}

// TestMultipleXORKeyStreamCalls tests that multiple calls produce correct
// concatenated output identical to a single large call.
func TestMultipleXORKeyStreamCalls(t *testing.T) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)
	rand.Read(key)
	rand.Read(nonce)

	totalSize := 4096
	input := make([]byte, totalSize)
	rand.Read(input)

	// Single call
	c1, _ := NewUnauthenticatedCipher(key, nonce)
	singleOutput := make([]byte, totalSize)
	c1.XORKeyStream(singleOutput, input)

	// Multiple calls with various chunk sizes
	chunks := []int{1, 7, 13, 64, 100, 256, 512}
	for _, chunk := range chunks {
		t.Run(fmt.Sprintf("chunk=%d", chunk), func(t *testing.T) {
			c2, _ := NewUnauthenticatedCipher(key, nonce)
			multiOutput := make([]byte, totalSize)
			offset := 0
			for offset < totalSize {
				end := offset + chunk
				if end > totalSize {
					end = totalSize
				}
				c2.XORKeyStream(multiOutput[offset:end], input[offset:end])
				offset = end
			}
			if !bytes.Equal(singleOutput, multiOutput) {
				t.Errorf("chunk=%d: multi-call output differs from single call", chunk)
			}
		})
	}
}

// TestEncryptDecrypt verifies that encrypting and decrypting returns the original data.
func TestEncryptDecrypt(t *testing.T) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)
	rand.Read(key)
	rand.Read(nonce)

	sizes := []int{1, 15, 16, 63, 64, 65, 255, 256, 257, 511, 512, 513, 1023, 1024, 4096, 65536}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			plaintext := make([]byte, size)
			rand.Read(plaintext)

			// Encrypt
			enc, _ := NewUnauthenticatedCipher(key, nonce)
			ciphertext := make([]byte, size)
			enc.XORKeyStream(ciphertext, plaintext)

			// Decrypt
			dec, _ := NewUnauthenticatedCipher(key, nonce)
			decrypted := make([]byte, size)
			dec.XORKeyStream(decrypted, ciphertext)

			if !bytes.Equal(plaintext, decrypted) {
				t.Errorf("size %d: decrypt(encrypt(plaintext)) != plaintext", size)
			}
		})
	}
}

// TestInvalidKeySize tests that wrong key sizes are rejected.
func TestInvalidKeySize(t *testing.T) {
	nonce := make([]byte, NonceSize)
	for _, keyLen := range []int{0, 16, 31, 33, 64} {
		key := make([]byte, keyLen)
		_, err := NewUnauthenticatedCipher(key, nonce)
		if err == nil {
			t.Errorf("key size %d: expected error", keyLen)
		}
	}
}

// TestInvalidNonceSize tests that wrong nonce sizes are rejected.
func TestInvalidNonceSize(t *testing.T) {
	key := make([]byte, KeySize)
	for _, nonceLen := range []int{0, 8, 11, 13, 23, 25, 32} {
		nonce := make([]byte, nonceLen)
		_, err := NewUnauthenticatedCipher(key, nonce)
		if err == nil {
			t.Errorf("nonce size %d: expected error", nonceLen)
		}
	}
}

// TestCounterWrap tests counter overflow detection.
func TestCounterWrap(t *testing.T) {
	key := make([]byte, KeySize)
	nonce := make([]byte, NonceSize)

	panics := func(fn func()) (p bool) {
		defer func() { p = recover() != nil }()
		fn()
		return
	}

	// Start near overflow and try to encrypt too much
	c, _ := NewUnauthenticatedCipher(key, nonce)
	c.SetCounter(0xfffffffe)
	buf := make([]byte, blockSize*3)
	if !panics(func() { c.XORKeyStream(buf, buf) }) {
		t.Error("expected panic on counter overflow")
	}
}

// TestLargeRandom performs a large random test comparing against reference.
func TestLargeRandom(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large random test in short mode")
	}

	for i := 0; i < 100; i++ {
		key := make([]byte, KeySize)
		nonce := make([]byte, NonceSize)
		rand.Read(key)
		rand.Read(nonce)

		// Random size between 1 and 8192
		sizeBytes := make([]byte, 2)
		rand.Read(sizeBytes)
		size := int(big.NewInt(0).SetBytes(sizeBytes).Int64())%8192 + 1

		input := make([]byte, size)
		rand.Read(input)

		ourCipher, _ := NewUnauthenticatedCipher(key, nonce)
		ourOutput := make([]byte, size)
		ourCipher.XORKeyStream(ourOutput, input)

		refCipher, _ := refchacha20.NewUnauthenticatedCipher(key, nonce)
		refOutput := make([]byte, size)
		refCipher.XORKeyStream(refOutput, input)

		if !bytes.Equal(ourOutput, refOutput) {
			t.Fatalf("iteration %d, size %d: mismatch with reference", i, size)
		}
	}
}
