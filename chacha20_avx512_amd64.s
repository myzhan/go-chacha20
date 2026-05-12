//go:build gc && !purego

#include "textflag.h"

// func xorKeyStreamAVX512(dst []byte, src []byte, key *[8]uint32, nonce *[3]uint32, counter *uint32)
// Requires: AVX512F
TEXT ·xorKeyStreamAVX512(SB), $2112-72
	MOVQ dst_base+0(FP), AX
	MOVQ src_base+24(FP), CX
	MOVQ src_len+32(FP), DX
	MOVQ key+48(FP), BX
	MOVQ nonce+56(FP), SI
	MOVQ counter+64(FP), DI

	// Load counter value
	MOVL (DI), R8

	// Set up counter offsets for 16 parallel blocks: 0..15
	MOVL $0, (SP)
	MOVL $1, 4(SP)
	MOVL $2, 8(SP)
	MOVL $3, 12(SP)
	MOVL $4, 16(SP)
	MOVL $5, 20(SP)
	MOVL $6, 24(SP)
	MOVL $7, 28(SP)
	MOVL $8, 32(SP)
	MOVL $9, 36(SP)
	MOVL $10, 40(SP)
	MOVL $11, 44(SP)
	MOVL $12, 48(SP)
	MOVL $13, 52(SP)
	MOVL $14, 56(SP)
	MOVL $15, 60(SP)

loop:
	// Process 16 blocks (1024 bytes) at a time
	CMPQ DX, $1024
	JB   done

	// Broadcast state into ZMM registers (each ZMM holds 16 copies of one word)
	// Row 0: constants "expand 32-byte k"
	MOVL         $0x61707865, R9
	VPBROADCASTD R9, Z0
	MOVL         $0x3320646e, R9
	VPBROADCASTD R9, Z1
	MOVL         $0x79622d32, R9
	VPBROADCASTD R9, Z2
	MOVL         $0x6b206574, R9
	VPBROADCASTD R9, Z3

	// Row 1: key[0:4]
	VPBROADCASTD (BX), Z4
	VPBROADCASTD 4(BX), Z5
	VPBROADCASTD 8(BX), Z6
	VPBROADCASTD 12(BX), Z7

	// Row 2: key[4:8]
	VPBROADCASTD 16(BX), Z8
	VPBROADCASTD 20(BX), Z9
	VPBROADCASTD 24(BX), Z10
	VPBROADCASTD 28(BX), Z11

	// Row 3: counter + offsets, nonce
	VPBROADCASTD (DI), Z12
	VPADDD       (SP), Z12, Z12
	VPBROADCASTD (SI), Z13
	VPBROADCASTD 4(SI), Z14
	VPBROADCASTD 8(SI), Z15

	// Save initial state to Z16-Z31
	VMOVDQA64 Z0, Z16
	VMOVDQA64 Z1, Z17
	VMOVDQA64 Z2, Z18
	VMOVDQA64 Z3, Z19
	VMOVDQA64 Z4, Z20
	VMOVDQA64 Z5, Z21
	VMOVDQA64 Z6, Z22
	VMOVDQA64 Z7, Z23
	VMOVDQA64 Z8, Z24
	VMOVDQA64 Z9, Z25
	VMOVDQA64 Z10, Z26
	VMOVDQA64 Z11, Z27
	VMOVDQA64 Z12, Z28
	VMOVDQA64 Z13, Z29
	VMOVDQA64 Z14, Z30
	VMOVDQA64 Z15, Z31

	// 10 double-rounds = 20 rounds
	MOVQ $10, R9

round_loop:
	// Column round
	// QR(0, 4, 8, 12)
	VPADDD  Z4, Z0, Z0
	VPXORD  Z0, Z12, Z12
	VPROLD  $16, Z12, Z12
	VPADDD  Z12, Z8, Z8
	VPXORD  Z8, Z4, Z4
	VPROLD  $12, Z4, Z4
	VPADDD  Z4, Z0, Z0
	VPXORD  Z0, Z12, Z12
	VPROLD  $8, Z12, Z12
	VPADDD  Z12, Z8, Z8
	VPXORD  Z8, Z4, Z4
	VPROLD  $7, Z4, Z4

	// QR(1, 5, 9, 13)
	VPADDD  Z5, Z1, Z1
	VPXORD  Z1, Z13, Z13
	VPROLD  $16, Z13, Z13
	VPADDD  Z13, Z9, Z9
	VPXORD  Z9, Z5, Z5
	VPROLD  $12, Z5, Z5
	VPADDD  Z5, Z1, Z1
	VPXORD  Z1, Z13, Z13
	VPROLD  $8, Z13, Z13
	VPADDD  Z13, Z9, Z9
	VPXORD  Z9, Z5, Z5
	VPROLD  $7, Z5, Z5

	// QR(2, 6, 10, 14)
	VPADDD  Z6, Z2, Z2
	VPXORD  Z2, Z14, Z14
	VPROLD  $16, Z14, Z14
	VPADDD  Z14, Z10, Z10
	VPXORD  Z10, Z6, Z6
	VPROLD  $12, Z6, Z6
	VPADDD  Z6, Z2, Z2
	VPXORD  Z2, Z14, Z14
	VPROLD  $8, Z14, Z14
	VPADDD  Z14, Z10, Z10
	VPXORD  Z10, Z6, Z6
	VPROLD  $7, Z6, Z6

	// QR(3, 7, 11, 15)
	VPADDD  Z7, Z3, Z3
	VPXORD  Z3, Z15, Z15
	VPROLD  $16, Z15, Z15
	VPADDD  Z15, Z11, Z11
	VPXORD  Z11, Z7, Z7
	VPROLD  $12, Z7, Z7
	VPADDD  Z7, Z3, Z3
	VPXORD  Z3, Z15, Z15
	VPROLD  $8, Z15, Z15
	VPADDD  Z15, Z11, Z11
	VPXORD  Z11, Z7, Z7
	VPROLD  $7, Z7, Z7

	// Diagonal round
	// QR(0, 5, 10, 15)
	VPADDD  Z5, Z0, Z0
	VPXORD  Z0, Z15, Z15
	VPROLD  $16, Z15, Z15
	VPADDD  Z15, Z10, Z10
	VPXORD  Z10, Z5, Z5
	VPROLD  $12, Z5, Z5
	VPADDD  Z5, Z0, Z0
	VPXORD  Z0, Z15, Z15
	VPROLD  $8, Z15, Z15
	VPADDD  Z15, Z10, Z10
	VPXORD  Z10, Z5, Z5
	VPROLD  $7, Z5, Z5

	// QR(1, 6, 11, 12)
	VPADDD  Z6, Z1, Z1
	VPXORD  Z1, Z12, Z12
	VPROLD  $16, Z12, Z12
	VPADDD  Z12, Z11, Z11
	VPXORD  Z11, Z6, Z6
	VPROLD  $12, Z6, Z6
	VPADDD  Z6, Z1, Z1
	VPXORD  Z1, Z12, Z12
	VPROLD  $8, Z12, Z12
	VPADDD  Z12, Z11, Z11
	VPXORD  Z11, Z6, Z6
	VPROLD  $7, Z6, Z6

	// QR(2, 7, 8, 13)
	VPADDD  Z7, Z2, Z2
	VPXORD  Z2, Z13, Z13
	VPROLD  $16, Z13, Z13
	VPADDD  Z13, Z8, Z8
	VPXORD  Z8, Z7, Z7
	VPROLD  $12, Z7, Z7
	VPADDD  Z7, Z2, Z2
	VPXORD  Z2, Z13, Z13
	VPROLD  $8, Z13, Z13
	VPADDD  Z13, Z8, Z8
	VPXORD  Z8, Z7, Z7
	VPROLD  $7, Z7, Z7

	// QR(3, 4, 9, 14)
	VPADDD  Z4, Z3, Z3
	VPXORD  Z3, Z14, Z14
	VPROLD  $16, Z14, Z14
	VPADDD  Z14, Z9, Z9
	VPXORD  Z9, Z4, Z4
	VPROLD  $12, Z4, Z4
	VPADDD  Z4, Z3, Z3
	VPXORD  Z3, Z14, Z14
	VPROLD  $8, Z14, Z14
	VPADDD  Z14, Z9, Z9
	VPXORD  Z9, Z4, Z4
	VPROLD  $7, Z4, Z4

	DECQ R9
	JNZ  round_loop

	// Add initial state back
	VPADDD Z16, Z0, Z0
	VPADDD Z17, Z1, Z1
	VPADDD Z18, Z2, Z2
	VPADDD Z19, Z3, Z3
	VPADDD Z20, Z4, Z4
	VPADDD Z21, Z5, Z5
	VPADDD Z22, Z6, Z6
	VPADDD Z23, Z7, Z7
	VPADDD Z24, Z8, Z8
	VPADDD Z25, Z9, Z9
	VPADDD Z26, Z10, Z10
	VPADDD Z27, Z11, Z11
	VPADDD Z28, Z12, Z12
	VPADDD Z29, Z13, Z13
	VPADDD Z30, Z14, Z14
	VPADDD Z31, Z15, Z15

	// De-interleave and XOR with source, write to dst.
	// We need to extract individual block data from the interleaved ZMM registers.
	// Each ZMM register holds 16 copies of the same word position across 16 blocks.
	// We need to transpose to get sequential block bytes.
	//
	// Strategy: Store state to stack, then write block-by-block using scalar extraction.
	// Save all 16 ZMM state registers to stack at offset 64
	VMOVDQU64 Z0, 64(SP)
	VMOVDQU64 Z1, 128(SP)
	VMOVDQU64 Z2, 192(SP)
	VMOVDQU64 Z3, 256(SP)
	VMOVDQU64 Z4, 320(SP)
	VMOVDQU64 Z5, 384(SP)
	VMOVDQU64 Z6, 448(SP)
	VMOVDQU64 Z7, 512(SP)
	VMOVDQU64 Z8, 576(SP)
	VMOVDQU64 Z9, 640(SP)
	VMOVDQU64 Z10, 704(SP)
	VMOVDQU64 Z11, 768(SP)
	VMOVDQU64 Z12, 832(SP)
	VMOVDQU64 Z13, 896(SP)
	VMOVDQU64 Z14, 960(SP)
	VMOVDQU64 Z15, 1024(SP)

	// Write 16 blocks. For block i, word j is at stack offset: 64 + j*64 + i*4
	// Block layout: word0 word1 ... word15 (each 4 bytes) = 64 bytes per block
	MOVQ $0, R9  // block index

write_block:
	CMPQ R9, $16
	JGE  advance

	// Calculate stack offset for this block: base = 64 + R9*4
	LEAQ 64(SP), R10
	LEAQ (R10)(R9*4), R11  // R11 = &stack[64 + block*4]

	// Calculate dst offset for this block: R9 * 64
	MOVQ R9, R12
	SHLQ $6, R12  // R12 = block * 64

	// Load 16 words for this block and XOR with src
	// Word 0: offset 0*64 from R11
	MOVL (R11), R13
	XORL (CX)(R12*1), R13
	MOVL R13, (AX)(R12*1)

	// Word 1: offset 1*64
	MOVL 64(R11), R13
	XORL 4(CX)(R12*1), R13
	MOVL R13, 4(AX)(R12*1)

	// Word 2: offset 2*64
	MOVL 128(R11), R13
	XORL 8(CX)(R12*1), R13
	MOVL R13, 8(AX)(R12*1)

	// Word 3: offset 3*64
	MOVL 192(R11), R13
	XORL 12(CX)(R12*1), R13
	MOVL R13, 12(AX)(R12*1)

	// Word 4: offset 4*64
	MOVL 256(R11), R13
	XORL 16(CX)(R12*1), R13
	MOVL R13, 16(AX)(R12*1)

	// Word 5: offset 5*64
	MOVL 320(R11), R13
	XORL 20(CX)(R12*1), R13
	MOVL R13, 20(AX)(R12*1)

	// Word 6: offset 6*64
	MOVL 384(R11), R13
	XORL 24(CX)(R12*1), R13
	MOVL R13, 24(AX)(R12*1)

	// Word 7: offset 7*64
	MOVL 448(R11), R13
	XORL 28(CX)(R12*1), R13
	MOVL R13, 28(AX)(R12*1)

	// Word 8: offset 8*64
	MOVL 512(R11), R13
	XORL 32(CX)(R12*1), R13
	MOVL R13, 32(AX)(R12*1)

	// Word 9: offset 9*64
	MOVL 576(R11), R13
	XORL 36(CX)(R12*1), R13
	MOVL R13, 36(AX)(R12*1)

	// Word 10: offset 10*64
	MOVL 640(R11), R13
	XORL 40(CX)(R12*1), R13
	MOVL R13, 40(AX)(R12*1)

	// Word 11: offset 11*64
	MOVL 704(R11), R13
	XORL 44(CX)(R12*1), R13
	MOVL R13, 44(AX)(R12*1)

	// Word 12: offset 12*64
	MOVL 768(R11), R13
	XORL 48(CX)(R12*1), R13
	MOVL R13, 48(AX)(R12*1)

	// Word 13: offset 13*64
	MOVL 832(R11), R13
	XORL 52(CX)(R12*1), R13
	MOVL R13, 52(AX)(R12*1)

	// Word 14: offset 14*64
	MOVL 896(R11), R13
	XORL 56(CX)(R12*1), R13
	MOVL R13, 56(AX)(R12*1)

	// Word 15: offset 15*64
	MOVL 960(R11), R13
	XORL 60(CX)(R12*1), R13
	MOVL R13, 60(AX)(R12*1)

	INCQ R9
	JMP  write_block

advance:
	// Advance pointers
	ADDQ $1024, CX
	ADDQ $1024, AX
	SUBQ $1024, DX
	ADDL $16, R8
	MOVL R8, (DI)
	JMP  loop

done:
	// Store updated counter
	MOVL R8, (DI)
	VZEROUPPER
	RET
