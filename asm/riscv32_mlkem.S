// ML-KEM-768 polynomial arithmetic for RV32IM.
//
// Hand-written scalar RISC-V implementation of the FIPS 203 NTT, inverse NTT,
// Montgomery basemul, and polynomial helpers. The zeta table has the reference
// FIPS 203 ordering (KYBER_ZETAS in src/mlkem.rs).
//
// No compressed, vector, or vendor-specific instructions are required. This
// therefore runs on generic RV32IM QEMU CPUs and on Espressif's RV32IMC/IMAC
// cores. Espressif PIE SIMD is not present on the generic cargo-qtest CPU.
//
// SPDX-License-Identifier: BSD-3-Clause

.option norvc
.text

// value = value * R^-1 mod q, with R = 2^16.
// Input and output are signed 32-bit values; qinv = -3327 and q = 3329.
.macro MONT_REDUCE value, tmp, qinv, q
    mul     \tmp, \value, \qinv
    slli    \tmp, \tmp, 16
    srai    \tmp, \tmp, 16
    mul     \tmp, \tmp, \q
    sub     \value, \value, \tmp
    srai    \value, \value, 16
.endm

// Centered Barrett reduction used by the reference NTT and inverse NTT.
.macro BARRETT_CENTERED value, tmp, tmp2, q
    li      \tmp, 20159
    mul     \tmp, \value, \tmp
    li      \tmp2, 33554432
    add     \tmp, \tmp, \tmp2
    srai    \tmp, \tmp, 26
    mul     \tmp, \tmp, \q
    sub     \value, \value, \tmp
.endm

// void riscv32_mlkem_ntt(int16_t poly[256], const int16_t zetas[128])
.p2align 2
.globl riscv32_mlkem_ntt
.type riscv32_mlkem_ntt, @function
riscv32_mlkem_ntt:
    addi    sp, sp, -28
    sw      s0, 0(sp)
    sw      s1, 4(sp)
    sw      s2, 8(sp)
    sw      s3, 12(sp)
    sw      s4, 16(sp)
    sw      s5, 20(sp)
    sw      s6, 24(sp)

    li      s0, 128                 // len
    addi    a1, a1, 2               // zetas[1]
    li      s5, -3327               // q^-1 mod 2^16
    li      s6, 3329

.Lntt_len:
    li      s2, 0                   // start
.Lntt_block:
    lh      t0, 0(a1)               // zeta
    addi    a1, a1, 2
    mv      s3, s2                  // j
    add     s4, s2, s0              // end = start + len
.Lntt_butterfly:
    slli    t1, s3, 1
    add     t1, a0, t1              // &poly[j]
    slli    t2, s0, 1
    add     t2, t1, t2              // &poly[j + len]
    lh      t3, 0(t1)
    lh      t4, 0(t2)

    mul     t5, t0, t4
    MONT_REDUCE t5, t6, s5, s6       // t = fqmul(zeta, poly[j + len])

    sub     t4, t3, t5
    add     t3, t3, t5
    sh      t4, 0(t2)
    sh      t3, 0(t1)

    addi    s3, s3, 1
    blt     s3, s4, .Lntt_butterfly

    add     s2, s2, s0
    add     s2, s2, s0              // start += 2 * len
    li      t6, 256
    blt     s2, t6, .Lntt_block

    srli    s0, s0, 1
    li      t6, 2
    bge     s0, t6, .Lntt_len

    // poly_ntt finishes with a centered Barrett reduction.
    mv      t0, a0
    li      t1, 256
.Lntt_reduce:
    lh      t2, 0(t0)
    BARRETT_CENTERED t2, t3, t4, s6
    sh      t2, 0(t0)
    addi    t0, t0, 2
    addi    t1, t1, -1
    bnez    t1, .Lntt_reduce

    lw      s0, 0(sp)
    lw      s1, 4(sp)
    lw      s2, 8(sp)
    lw      s3, 12(sp)
    lw      s4, 16(sp)
    lw      s5, 20(sp)
    lw      s6, 24(sp)
    addi    sp, sp, 28
    ret
.size riscv32_mlkem_ntt, .-riscv32_mlkem_ntt

// void riscv32_mlkem_invntt(int16_t poly[256], const int16_t zetas[128])
.p2align 2
.globl riscv32_mlkem_invntt
.type riscv32_mlkem_invntt, @function
riscv32_mlkem_invntt:
    addi    sp, sp, -28
    sw      s0, 0(sp)
    sw      s1, 4(sp)
    sw      s2, 8(sp)
    sw      s3, 12(sp)
    sw      s4, 16(sp)
    sw      s5, 20(sp)
    sw      s6, 24(sp)

    li      s0, 2                   // len
    addi    a1, a1, 254             // &zetas[127]
    li      s5, -3327
    li      s6, 3329

.Linvntt_len:
    li      s2, 0                   // start
.Linvntt_block:
    lh      t0, 0(a1)               // zeta
    addi    a1, a1, -2
    mv      s3, s2                  // j
    add     s4, s2, s0              // end = start + len
.Linvntt_butterfly:
    slli    t1, s3, 1
    add     t1, a0, t1              // &poly[j]
    slli    t2, s0, 1
    add     t2, t1, t2              // &poly[j + len]
    lh      t3, 0(t1)               // old poly[j]
    lh      t4, 0(t2)

    add     t5, t3, t4
    BARRETT_CENTERED t5, t6, a4, s6
    sh      t5, 0(t1)

    sub     t4, t4, t3              // poly[j + len] - old poly[j]
    slli    t4, t4, 16              // reference wrapping i16 subtraction
    srai    t4, t4, 16
    mul     t5, t0, t4
    MONT_REDUCE t5, t6, s5, s6
    sh      t5, 0(t2)

    addi    s3, s3, 1
    blt     s3, s4, .Linvntt_butterfly

    add     s2, s2, s0
    add     s2, s2, s0
    li      t6, 256
    blt     s2, t6, .Linvntt_block

    slli    s0, s0, 1
    li      t6, 128
    ble     s0, t6, .Linvntt_len

    // Fold Montgomery scaling and the 1/128 inverse factor into every word.
    mv      t0, a0
    li      t1, 256
    li      t2, 1441                // mont^2 / 128 mod q
.Linvntt_scale:
    lh      t3, 0(t0)
    mul     t3, t3, t2
    MONT_REDUCE t3, t4, s5, s6
    sh      t3, 0(t0)
    addi    t0, t0, 2
    addi    t1, t1, -1
    bnez    t1, .Linvntt_scale

    lw      s0, 0(sp)
    lw      s1, 4(sp)
    lw      s2, 8(sp)
    lw      s3, 12(sp)
    lw      s4, 16(sp)
    lw      s5, 20(sp)
    lw      s6, 24(sp)
    addi    sp, sp, 28
    ret
.size riscv32_mlkem_invntt, .-riscv32_mlkem_invntt

// Canonical Barrett reduction to [0, 3328]. Corrections are branchless.
// void riscv32_mlkem_reduce(int16_t poly[256])
.p2align 2
.globl riscv32_mlkem_reduce
.type riscv32_mlkem_reduce, @function
riscv32_mlkem_reduce:
    li      t0, 256
    li      t1, 3329
    li      t2, 20159
.Lreduce_loop:
    lh      t3, 0(a0)
    mul     t4, t3, t2
    srai    t4, t4, 26
    mul     t4, t4, t1
    sub     t3, t3, t4

    slt     t4, t3, zero            // add q when negative
    sub     t4, zero, t4
    and     t4, t4, t1
    add     t3, t3, t4

    slt     t4, t3, t1              // subtract q when still >= q
    xori    t4, t4, 1
    sub     t4, zero, t4
    and     t4, t4, t1
    sub     t3, t3, t4

    sh      t3, 0(a0)
    addi    a0, a0, 2
    addi    t0, t0, -1
    bnez    t0, .Lreduce_loop
    ret
.size riscv32_mlkem_reduce, .-riscv32_mlkem_reduce

// void riscv32_mlkem_add(int16_t *r, const int16_t *a, const int16_t *b)
.p2align 2
.globl riscv32_mlkem_add
.type riscv32_mlkem_add, @function
riscv32_mlkem_add:
    li      t0, 256
.Ladd_loop:
    lh      t1, 0(a1)
    lh      t2, 0(a2)
    add     t1, t1, t2
    sh      t1, 0(a0)
    addi    a0, a0, 2
    addi    a1, a1, 2
    addi    a2, a2, 2
    addi    t0, t0, -1
    bnez    t0, .Ladd_loop
    ret
.size riscv32_mlkem_add, .-riscv32_mlkem_add

// void riscv32_mlkem_sub(int16_t *r, const int16_t *a, const int16_t *b)
.p2align 2
.globl riscv32_mlkem_sub
.type riscv32_mlkem_sub, @function
riscv32_mlkem_sub:
    li      t0, 256
.Lsub_loop:
    lh      t1, 0(a1)
    lh      t2, 0(a2)
    sub     t1, t1, t2
    sh      t1, 0(a0)
    addi    a0, a0, 2
    addi    a1, a1, 2
    addi    a2, a2, 2
    addi    t0, t0, -1
    bnez    t0, .Lsub_loop
    ret
.size riscv32_mlkem_sub, .-riscv32_mlkem_sub

// One degree-two product in Z_q[X]/(X^2-zeta). a4 selects accumulation.
// t0..t4 hold a0,a1,b0,b1,zeta. t5,t6 produce r0,r1.
.macro BASEMUL_PAIR offset
    mul     t5, t1, t3
    MONT_REDUCE t5, a5, s1, s2
    mul     t5, t5, t4
    MONT_REDUCE t5, a5, s1, s2
    mul     a6, t0, t2
    MONT_REDUCE a6, a5, s1, s2
    add     t5, t5, a6

    mul     t6, t0, t3
    MONT_REDUCE t6, a5, s1, s2
    mul     a6, t1, t2
    MONT_REDUCE a6, a5, s1, s2
    add     t6, t6, a6

    beqz    a4, .Lbasemul_no_acc\@
    lh      a7, \offset(a0)
    add     t5, t5, a7
    lh      a7, \offset+2(a0)
    add     t6, t6, a7
.Lbasemul_no_acc\@:
    sh      t5, \offset(a0)
    sh      t6, \offset+2(a0)
.endm

// Public entry points share the loop; a4 = 0 computes r = a*b and a4 = 1
// computes r += a*b.
.p2align 2
.globl riscv32_mlkem_basemul
.type riscv32_mlkem_basemul, @function
riscv32_mlkem_basemul:
    li      a4, 0
    j       .Lbasemul_impl
.size riscv32_mlkem_basemul, .-riscv32_mlkem_basemul

.p2align 2
.globl riscv32_mlkem_basemul_acc
.type riscv32_mlkem_basemul_acc, @function
riscv32_mlkem_basemul_acc:
    li      a4, 1
    // Fall through to the shared implementation.
.size riscv32_mlkem_basemul_acc, .-riscv32_mlkem_basemul_acc

.Lbasemul_impl:
    addi    sp, sp, -12
    sw      s0, 0(sp)
    sw      s1, 4(sp)
    sw      s2, 8(sp)
    li      s0, 64
    li      s1, -3327
    li      s2, 3329

.Lbasemul_loop:
    lh      t0, 0(a1)
    lh      t1, 2(a1)
    lh      t2, 0(a2)
    lh      t3, 2(a2)
    lh      t4, 0(a3)
    BASEMUL_PAIR 0

    lh      t0, 4(a1)
    lh      t1, 6(a1)
    lh      t2, 4(a2)
    lh      t3, 6(a2)
    sub     t4, zero, t4             // second pair uses -zeta
    BASEMUL_PAIR 4

    addi    a0, a0, 8
    addi    a1, a1, 8
    addi    a2, a2, 8
    addi    a3, a3, 2
    addi    s0, s0, -1
    bnez    s0, .Lbasemul_loop

    lw      s0, 0(sp)
    lw      s1, 4(sp)
    lw      s2, 8(sp)
    addi    sp, sp, 12
    ret

.section .note.GNU-stack,"",@progbits
