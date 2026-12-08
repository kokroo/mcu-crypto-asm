//! ML-DSA-65 (FIPS 204) signature scheme, driver-grade API.
//!
//! The lattice core (NTT, ring arithmetic, and the DSP SIMD assembly behind
//! it) lives in [`crate::mldsa`]; this module adds the scheme: key expansion
//! from a 32-byte seed, hedged and deterministic signing, and verification.
//! Byte layouts follow FIPS 204 Table 2:
//!
//! | object | size |
//! |---|---|
//! | verifying key `pk = ρ ‖ t1` | [`PK_SIZE`] (1952) |
//! | signature `σ = c̃ ‖ z ‖ h` | [`SIG_SIZE`] (3309) |
//! | message representative `μ` | [`MU_SIZE`] (64) |
//!
//! The signing key never leaves this module as anything but its seed `ξ`:
//! `ML-DSA.KeyGen_internal(ξ)` is re-run on every call, exactly as FIPS 204
//! describes and as the embassy driver contract requires.
//!
//! # Structure and performance
//!
//! The implementation follows the reference (`pq-crystals/dilithium`) and
//! the pqm4 Cortex-M4 port operation for operation, so the assembly backend
//! of [`crate::mldsa`] sees the data flow it was written for: the matrix `A`
//! is sampled *directly in the NTT domain* (the NTT is a bijection, so this
//! is what FIPS 204 algorithm 30 calls for and what both C implementations
//! do), `s1`, `s2` and `t0` are transformed once per key expansion, and
//! each signing attempt costs `L` forward NTTs, `K · L` pointwise
//! multiply-accumulates, `K` inverse NTTs for `w`, and one
//! pointwise/inverse pair each for `c·s1`, `c·s2` and `c·t0` — the same
//! transform count as the reference, so the Cortex-M4 numbers carry over.
//! `A` is expanded once per signature (outside the rejection loop, as in
//! the reference) but one row at a time where the whole matrix is not
//! needed, which keeps key generation and verification near `20 KB` of
//! stack instead of the reference's `~60 KB`.
//!
//! # SHA-3 XOF backends
//!
//! Like [`crate::mlkem768`]: with this crate's own SHAKE driver features
//! registered, ML-DSA hashes with this crate's Keccak implementation. When
//! the `embassy-crypto-ml-dsa-65` driver is enabled but a SHAKE driver
//! feature is not, the hashes go through the embassy-crypto global drivers
//! instead — so a hardware driver registered elsewhere in the tree serves
//! ML-DSA rather than this crate's software Keccak.

use crate::mldsa::{Polynomial, MLDSA_N, MLDSA_Q};

/// Size of the signing key, the seed `ξ` (FIPS 204 Table 2).
pub const SEED_SIZE: usize = 32;
/// Size of the verifying key `pk = ρ ‖ t1` (FIPS 204 Table 2).
pub const PK_SIZE: usize = 32 + K * T1_POLY_BYTES;
/// Size of the signature `σ = c̃ ‖ z ‖ h` (FIPS 204 Table 2).
pub const SIG_SIZE: usize = C_TILDE_LEN + L * Z_POLY_BYTES + OMEGA + K;
/// Size of the message representative `μ` (FIPS 204 section 6.2).
pub const MU_SIZE: usize = 64;
/// Longest context string of FIPS 204.
pub const MAX_CONTEXT_SIZE: usize = 255;

/// Rows `k` of the matrix `A` (FIPS 204 Table 1).
const K: usize = 6;
/// Columns `l` of the matrix `A` (FIPS 204 Table 1).
const L: usize = 5;
/// Private-key range `η` of ML-DSA-65.
const ETA: i32 = 4;
/// Number `τ` of nonzero coefficients of the challenge.
const TAU: usize = 49;
/// `β = τ · η`, the bound on `‖c · s‖∞`.
const BETA: i32 = TAU as i32 * ETA;
/// Mask range `γ1 = 2^19`.
const GAMMA1: i32 = 1 << 19;
/// Low-order rounding range `γ2 = (q − 1) / 32`.
const GAMMA2: i32 = (MLDSA_Q - 1) / 32;
/// `m = (q − 1) / (2 γ2)`, the modulus of the corrected high bits.
const M: i32 = (MLDSA_Q - 1) / (2 * GAMMA2);
/// Maximum number `ω` of ones in the hint.
const OMEGA: usize = 55;
/// Bytes of `c̃ = H(μ ‖ Encode(w1))`, `λ / 4` with `λ = 192`.
const C_TILDE_LEN: usize = 48;
/// `d = 13`, the bit width of `Power2Round`.
const D: i32 = 13;

/// Bits per coefficient of `t1` in `pk` (`bitlen(q) − d`).
const T1_BITS: usize = 10;
/// Bytes per `t1` polynomial (`256 · 10 / 8`).
const T1_POLY_BYTES: usize = MLDSA_N * T1_BITS / 8;
/// Bytes per `z` polynomial (`256 · 20 / 8`, `γ1 = 2^19`).
const Z_POLY_BYTES: usize = MLDSA_N * 20 / 8;
/// Bytes per `w1` polynomial (`256 · 4 / 8`, `m = 16`).
const W1_POLY_BYTES: usize = MLDSA_N * 4 / 8;

/// Error returned by signing and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The context string is longer than [`MAX_CONTEXT_SIZE`], or the
    /// rejection loop ran out of nonces (which no realistic input causes).
    InvalidInput,
    /// The signature does not verify, a malformed encoding included.
    InvalidSignature,
}

// ---------------------------------------------------------------------------
// SHA-3 / SHAKE backends (see the module documentation)
// ---------------------------------------------------------------------------

#[cfg(not(all(
    feature = "embassy-crypto-ml-dsa-65",
    not(feature = "embassy-crypto-shake128")
)))]
mod shake128_backend {
    pub struct Xof(crate::keccak::KeccakSponge);
    pub struct Reader(crate::keccak::KeccakReader);

    impl Xof {
        pub fn new() -> Self {
            Self(crate::keccak::KeccakSponge::new(
                168,
                crate::keccak::SHAKE_DOMAIN_SEP,
            ))
        }
        pub fn absorb(&mut self, data: &[u8]) {
            self.0.absorb(data);
        }
        pub fn finish(self) -> Reader {
            Reader(self.0.finalize())
        }
    }
    impl Reader {
        pub fn squeeze(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
}

#[cfg(all(
    feature = "embassy-crypto-ml-dsa-65",
    not(feature = "embassy-crypto-shake128")
))]
mod shake128_backend {
    pub struct Xof(embassy_crypto::Shake128);
    pub struct Reader(embassy_crypto::Shake128Reader);

    impl Xof {
        pub fn new() -> Self {
            Self(embassy_crypto::Shake128::new())
        }
        pub fn absorb(&mut self, data: &[u8]) {
            self.0.update(data);
        }
        pub fn finish(self) -> Reader {
            Reader(self.0.finalize())
        }
    }
    impl Reader {
        pub fn squeeze(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
}

#[cfg(not(all(
    feature = "embassy-crypto-ml-dsa-65",
    not(feature = "embassy-crypto-shake256")
)))]
mod shake256_backend {
    pub struct Xof(crate::keccak::KeccakSponge);
    pub struct Reader(crate::keccak::KeccakReader);

    impl Xof {
        pub fn new() -> Self {
            Self(crate::keccak::KeccakSponge::new(
                136,
                crate::keccak::SHAKE_DOMAIN_SEP,
            ))
        }
        pub fn absorb(&mut self, data: &[u8]) {
            self.0.absorb(data);
        }
        pub fn finish(self) -> Reader {
            Reader(self.0.finalize())
        }
    }
    impl Reader {
        pub fn squeeze(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
}

#[cfg(all(
    feature = "embassy-crypto-ml-dsa-65",
    not(feature = "embassy-crypto-shake256")
))]
mod shake256_backend {
    pub struct Xof(embassy_crypto::Shake256);
    pub struct Reader(embassy_crypto::Shake256Reader);

    impl Xof {
        pub fn new() -> Self {
            Self(embassy_crypto::Shake256::new())
        }
        pub fn absorb(&mut self, data: &[u8]) {
            self.0.update(data);
        }
        pub fn finish(self) -> Reader {
            Reader(self.0.finalize())
        }
    }
    impl Reader {
        pub fn squeeze(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
}

/// One-shot SHAKE256.
fn shake256(input: &[u8], out: &mut [u8]) {
    let mut xof = shake256_backend::Xof::new();
    xof.absorb(input);
    xof.finish().squeeze(out);
}

// ---------------------------------------------------------------------------
// Bit packing (FIPS 204 algorithms 17 and 18)
// ---------------------------------------------------------------------------

/// `SimpleBitPack`: `MLDSA_N` values of `bits` bits each, little-endian.
fn pack_bits(values: &[i32], bits: usize, out: &mut [u8]) {
    debug_assert_eq!(values.len(), MLDSA_N);
    debug_assert_eq!(out.len(), MLDSA_N * bits / 8);
    out.fill(0);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut n = 0usize;
    let mut o = 0usize;
    for &v in values {
        acc |= (v as u64 & mask) << n;
        n += bits;
        while n >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            n -= 8;
        }
    }
    if n > 0 {
        out[o] = acc as u8;
    }
}

/// The inverse of [`pack_bits`].
fn unpack_bits(inp: &[u8], bits: usize, out: &mut [i32]) {
    debug_assert_eq!(out.len(), MLDSA_N);
    debug_assert_eq!(inp.len(), MLDSA_N * bits / 8);
    let mask = (1u64 << bits) - 1;
    let mut acc = 0u64;
    let mut n = 0usize;
    let mut i = 0usize;
    for slot in out.iter_mut() {
        while n < bits {
            acc |= (inp[i] as u64) << n;
            i += 1;
            n += 8;
        }
        *slot = (acc & mask) as i32;
        acc >>= bits;
        n -= bits;
    }
}

// ---------------------------------------------------------------------------
// Coefficient-domain helpers (FIPS 204 algorithms 35 to 40)
// ---------------------------------------------------------------------------

/// Reduce a coefficient into `[0, q)`, the standard representative that
/// `Power2Round` and `Decompose` assume.
#[inline]
fn canonical(x: i32) -> i32 {
    let mut x = x;
    if x < 0 {
        x += MLDSA_Q;
    }
    if x >= MLDSA_Q {
        x -= MLDSA_Q;
    }
    x
}

/// Reduce every coefficient of `p` into `[0, q)`.
fn canonicalize(p: &mut Polynomial) {
    p.reduce32();
    for c in p.coeffs.iter_mut() {
        *c = canonical(*c);
    }
}

/// `‖p‖∞ ≥ bound` on the balanced representatives (FIPS 204 algorithm 19).
fn chknorm(p: &Polynomial, bound: i32) -> bool {
    p.coeffs.iter().any(|&c| c.abs() >= bound)
}

/// `Power2Round` (FIPS 204 algorithm 35): `a = a1 · 2^d + a0` with
/// `−2^{d−1} < a0 ≤ 2^{d−1}`. `a` is the standard representative.
fn power2round(a: i32) -> (i32, i32) {
    let m = 1 << D;
    let mut r0 = a % m;
    if r0 > m / 2 {
        r0 -= m;
    }
    ((a - r0) >> D, r0)
}

/// `Decompose` (FIPS 204 algorithm 36): `a = r1 · 2γ2 + r0` with
/// `−γ2 < r0 ≤ γ2`, except `a = q − 1` which maps to `(0, −1)`. `a` is the
/// standard representative; `r1` comes out in `[0, m)`.
fn decompose(a: i32) -> (i32, i32) {
    let m2 = 2 * GAMMA2;
    let mut r0 = a % m2;
    if r0 > GAMMA2 {
        r0 -= m2;
    }
    let diff = a - r0;
    if diff == MLDSA_Q - 1 {
        (0, r0 - 1)
    } else {
        (diff / m2, r0)
    }
}

/// `HighBits` (FIPS 204 algorithm 37).
#[inline]
fn high_bits(a: i32) -> i32 {
    decompose(a).0
}

/// `LowBits` (FIPS 204 algorithm 38).
#[inline]
fn low_bits(a: i32) -> i32 {
    decompose(a).1
}

/// `UseHint` (FIPS 204 algorithm 40): the high bits of `a` corrected by the
/// hint bit. `a` is the standard representative.
fn use_hint(hint: bool, a: i32) -> i32 {
    let (r1, r0) = decompose(a);
    if !hint {
        return r1;
    }
    if r0 > 0 {
        (r1 + 1) % M
    } else {
        (r1 + M - 1) % M
    }
}

// ---------------------------------------------------------------------------
// Sampling (FIPS 204 algorithms 29 to 34)
// ---------------------------------------------------------------------------

/// `SampleInBall` (FIPS 204 algorithm 29): the challenge polynomial `c`.
fn sample_in_ball(c_tilde: &[u8]) -> Polynomial {
    debug_assert_eq!(c_tilde.len(), C_TILDE_LEN);
    let mut xof = shake256_backend::Xof::new();
    xof.absorb(c_tilde);
    let mut reader = xof.finish();

    let mut signs = [0u8; 8];
    reader.squeeze(&mut signs);

    let mut c = Polynomial::ZERO;
    let mut j = [0u8; 1];
    for i in (MLDSA_N - TAU)..MLDSA_N {
        reader.squeeze(&mut j);
        while j[0] as usize > i {
            reader.squeeze(&mut j);
        }
        let idx = j[0] as usize;
        c.coeffs[i] = c.coeffs[idx];
        let bit = i + TAU - MLDSA_N;
        c.coeffs[idx] = if signs[bit / 8] >> (bit % 8) & 1 == 1 {
            -1
        } else {
            1
        };
    }
    c
}

/// `RejNTTPoly` (FIPS 204 algorithm 30): one entry of `Â`.
///
/// The samples *are* the NTT-domain coefficients: the transform is a
/// bijection, so uniform coefficients in `R̂_q` are what FIPS 204 calls for
/// and neither the reference C nor pqm4 transforms the result afterwards.
/// The stream is `SHAKE128(ρ ‖ s ‖ r)` with `r` the row and `s` the column,
/// i.e. the little-endian nonce `(r << 8) | s` of the reference code.
fn rej_ntt_poly(rho: &[u8], row: usize, col: usize) -> Polynomial {
    let mut xof = shake128_backend::Xof::new();
    xof.absorb(rho);
    xof.absorb(&[col as u8, row as u8]);
    let mut reader = xof.finish();

    let mut out = Polynomial::ZERO;
    let mut ctr = 0usize;
    let mut buf = [0u8; 3];
    while ctr < MLDSA_N {
        reader.squeeze(&mut buf);
        // CoeffFromThreeBytes: little-endian, top bit cleared, reject ≥ q.
        let z = u32::from(buf[0]) | (u32::from(buf[1]) << 8) | (u32::from(buf[2] & 0x7f) << 16);
        if z < MLDSA_Q as u32 {
            out.coeffs[ctr] = z as i32;
            ctr += 1;
        }
    }
    out
}

/// `RejBoundedPoly` (FIPS 204 algorithm 31) for `η = 4`: coefficients in
/// `[−η, η]` from `SHAKE256(ρ' ‖ nonce_le16)`, two nibbles per byte.
fn rej_bounded_poly(rho_prime: &[u8], nonce: u16) -> Polynomial {
    let mut input = [0u8; 66];
    input[..64].copy_from_slice(rho_prime);
    input[64..].copy_from_slice(&nonce.to_le_bytes());

    let mut xof = shake256_backend::Xof::new();
    xof.absorb(&input);
    let mut reader = xof.finish();

    // Two SHAKE256 blocks hold 544 nibbles, whose expectation (306) sits
    // well above the 256 coefficients needed; the fallback continues the
    // same stream for the tail of the distribution.
    let mut buf = [0u8; 272];
    reader.squeeze(&mut buf);

    let mut out = Polynomial::ZERO;
    let mut ctr = 0usize;
    for &b in buf.iter() {
        for nib in [b & 0x0f, b >> 4] {
            if nib < 9 && ctr < MLDSA_N {
                out.coeffs[ctr] = ETA - i32::from(nib);
                ctr += 1;
            }
        }
        if ctr == MLDSA_N {
            break;
        }
    }
    while ctr < MLDSA_N {
        let mut b = [0u8; 1];
        reader.squeeze(&mut b);
        for nib in [b[0] & 0x0f, b[0] >> 4] {
            if nib < 9 && ctr < MLDSA_N {
                out.coeffs[ctr] = ETA - i32::from(nib);
                ctr += 1;
            }
        }
    }
    out
}

/// `ExpandMask` (FIPS 204 algorithm 34): one `y` polynomial with
/// coefficients in `(−γ1, γ1)`, from `SHAKE256(ρ' ‖ nonce_le16)` packed
/// 20 bits each.
fn expand_mask_poly(rho_prime: &[u8], nonce: u16) -> Polynomial {
    let mut input = [0u8; 66];
    input[..64].copy_from_slice(rho_prime);
    input[64..].copy_from_slice(&nonce.to_le_bytes());

    let mut buf = [0u8; Z_POLY_BYTES];
    shake256(&input, &mut buf);

    let mut packed = [0i32; MLDSA_N];
    unpack_bits(&buf, 20, &mut packed);
    let mut out = Polynomial::ZERO;
    for i in 0..MLDSA_N {
        // BitPack(γ1 − 1, γ1): the stored value is `γ1 − y`.
        out.coeffs[i] = GAMMA1 - packed[i];
    }
    out
}

// ---------------------------------------------------------------------------
// Key expansion (FIPS 204 algorithms 6, 22 and 23)
// ---------------------------------------------------------------------------

/// The signing key as the driver uses it: everything `Sign_internal` needs,
/// derived from the seed on every call.
struct ExpandedSigningKey {
    /// `pk = ρ ‖ t1`; `ρ` seeds the matrix, `t1` is not needed while signing.
    pk: [u8; PK_SIZE],
    /// The `K` of `(ρ, ρ', K)`, the base of the signing randomness.
    key: [u8; 32],
    /// `tr = H(pk)`, the prefix of the message representative.
    tr: [u8; 64],
    /// `NTT(s1)`.
    s1_hat: [Polynomial; L],
    /// `NTT(s2)`.
    s2_hat: [Polynomial; K],
    /// `NTT(t0)`.
    t0_hat: [Polynomial; K],
}

/// `ML-DSA.KeyGen_internal(ξ)` (FIPS 204 algorithm 6), keeping exactly what
/// signing needs: the verifying key, `tr`, `K` and the transformed secret
/// vectors. `A` is not stored; signing samples it once per signature and
/// key generation and verification sample it a row at a time.
fn keygen(seed: &[u8; SEED_SIZE]) -> ExpandedSigningKey {
    // (ρ, ρ', K) ← H(ξ ‖ k ‖ l, 1024)
    let mut input = [0u8; SEED_SIZE + 2];
    input[..SEED_SIZE].copy_from_slice(seed);
    input[SEED_SIZE] = K as u8;
    input[SEED_SIZE + 1] = L as u8;
    let mut stream = [0u8; 128];
    shake256(&input, &mut stream);
    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key = [0u8; 32];
    rho.copy_from_slice(&stream[..32]);
    rho_prime.copy_from_slice(&stream[32..96]);
    key.copy_from_slice(&stream[96..128]);

    // s1 from ρ' with nonces 0..l, transformed as it is sampled.
    let mut s1_hat = [Polynomial::ZERO; L];
    for (i, p) in s1_hat.iter_mut().enumerate() {
        *p = rej_bounded_poly(&rho_prime, i as u16);
        p.ntt();
    }

    // s2 from ρ' with nonces l..l+k; it stays in coefficient form until
    // `t = A·s1 + s2` is known, then joins the NTT domain.
    let mut s2 = [Polynomial::ZERO; K];
    for (i, p) in s2.iter_mut().enumerate() {
        *p = rej_bounded_poly(&rho_prime, (L + i) as u16);
    }

    // t = A·s1 + s2, one matrix row at a time: the reference keeps the
    // whole matrix, sampling it row-wise saves ~30 KB of stack.
    let mut t = [Polynomial::ZERO; K];
    for (row, p) in t.iter_mut().enumerate() {
        let mut acc = Polynomial::ZERO;
        for col in 0..L {
            let a = rej_ntt_poly(&rho, row, col);
            a.pointwise_acc_mont(&s1_hat[col], &mut acc);
        }
        acc.reduce32();
        acc.invntt_tomont();
        canonicalize(&mut acc);
        *p = acc.add(&s2[row]);
        canonicalize(p);
    }

    // (t1, t0) ← Power2Round(t); t1 goes into the verifying key, t0 is
    // transformed for signing.
    let mut pk = [0u8; PK_SIZE];
    pk[..32].copy_from_slice(&rho);
    let mut t0_hat = [Polynomial::ZERO; K];
    for (row, p) in t.iter().enumerate() {
        let mut t1 = [0i32; MLDSA_N];
        let mut t0 = Polynomial::ZERO;
        for i in 0..MLDSA_N {
            let (r1, r0) = power2round(p.coeffs[i]);
            t1[i] = r1;
            t0.coeffs[i] = r0;
        }
        let from = 32 + row * T1_POLY_BYTES;
        pack_bits(&t1, T1_BITS, &mut pk[from..from + T1_POLY_BYTES]);
        t0.ntt();
        t0_hat[row] = t0;
    }

    // `tr = H(pk)`.
    let mut tr = [0u8; 64];
    shake256(&pk, &mut tr);

    let mut s2_hat = [Polynomial::ZERO; K];
    for (row, p) in s2_hat.iter_mut().enumerate() {
        *p = s2[row];
        p.ntt();
    }

    ExpandedSigningKey {
        pk,
        key,
        tr,
        s1_hat,
        s2_hat,
        t0_hat,
    }
}

// ---------------------------------------------------------------------------
// Message representative (FIPS 204 section 6.2)
// ---------------------------------------------------------------------------

/// `μ = H(tr ‖ M')` with `M' = 0x00 ‖ int8(|ctx|) ‖ ctx ‖ M`.
fn compute_mu(tr: &[u8; 64], ctx: &[u8], msg: &[u8]) -> [u8; MU_SIZE] {
    debug_assert!(ctx.len() <= MAX_CONTEXT_SIZE);
    let mut xof = shake256_backend::Xof::new();
    xof.absorb(tr);
    xof.absorb(&[0x00, ctx.len() as u8]);
    xof.absorb(ctx);
    xof.absorb(msg);
    let mut mu = [0u8; MU_SIZE];
    xof.finish().squeeze(&mut mu);
    mu
}

// ---------------------------------------------------------------------------
// Signing (FIPS 204 algorithms 7 and 2)
// ---------------------------------------------------------------------------

/// `ML-DSA.Sign_internal` (FIPS 204 algorithm 7) on the representative `μ`.
fn sign_mu(
    key: &ExpandedSigningKey,
    mu: &[u8; MU_SIZE],
    rnd: &[u8; 32],
) -> Result<[u8; SIG_SIZE], Error> {
    // ρ'' = H(K ‖ rnd ‖ μ, 512)
    let mut input = [0u8; 64 + MU_SIZE];
    input[..32].copy_from_slice(&key.key);
    input[32..64].copy_from_slice(rnd);
    input[64..].copy_from_slice(mu);
    let mut rho_prime = [0u8; 64];
    shake256(&input, &mut rho_prime);

    let rho = &key.pk[..32];

    // The matrix is sampled once per signature and reused by every attempt
    // of the rejection loop, exactly as `polyvec_matrix_expand` sits above
    // the `rej:` label in the reference.
    let mut mat = [[Polynomial::ZERO; L]; K];
    for (row, m) in mat.iter_mut().enumerate() {
        for (col, p) in m.iter_mut().enumerate() {
            *p = rej_ntt_poly(rho, row, col);
        }
    }

    let mut w1_bytes = [0u8; K * W1_POLY_BYTES];

    // Nonce bases of complete ExpandMask batches: `l` nonces per attempt,
    // the last base that leaves room for all of them in `u16`.
    for nonce in (0..=u16::MAX - (L as u16 - 1)).step_by(L) {
        // y = ExpandMask(ρ'', nonce); `z` is its NTT-domain copy for the
        // matrix product below, and holds the response z = y + c·s1 after.
        let mut y = [Polynomial::ZERO; L];
        for (i, p) in y.iter_mut().enumerate() {
            *p = expand_mask_poly(&rho_prime, nonce + i as u16);
        }
        let mut z = y;
        for p in z.iter_mut() {
            p.ntt();
        }

        // w = A·y, then back to coefficient form.
        let mut w = [Polynomial::ZERO; K];
        for (row, p) in w.iter_mut().enumerate() {
            let mut acc = Polynomial::ZERO;
            for col in 0..L {
                mat[row][col].pointwise_acc_mont(&z[col], &mut acc);
            }
            acc.reduce32();
            acc.invntt_tomont();
            canonicalize(&mut acc);
            *p = acc;
        }

        // c̃ = H(μ ‖ Encode(w1)); the high bits are packed straight out of
        // `Decompose`, so `w` only lives until `a = w − c·s2` is formed.
        for (row, p) in w.iter().enumerate() {
            let mut hi = [0i32; MLDSA_N];
            for i in 0..MLDSA_N {
                hi[i] = high_bits(p.coeffs[i]);
            }
            let from = row * W1_POLY_BYTES;
            pack_bits(&hi, 4, &mut w1_bytes[from..from + W1_POLY_BYTES]);
        }
        let mut c_tilde = [0u8; C_TILDE_LEN];
        {
            let mut xof = shake256_backend::Xof::new();
            xof.absorb(mu);
            xof.absorb(&w1_bytes);
            xof.finish().squeeze(&mut c_tilde);
        }

        // c = SampleInBall(c̃), transformed for the products below.
        let mut c = sample_in_ball(&c_tilde);
        c.ntt();

        // z = y + c·s1; reject if it could reveal the secret. `z` still
        // holds NTT(y) here, which nothing needs any more.
        for (i, p) in z.iter_mut().enumerate() {
            let mut cs1 = c.pointwise_mont(&key.s1_hat[i]);
            cs1.invntt_tomont();
            canonicalize(&mut cs1);
            *p = y[i].add(&cs1);
            p.reduce32();
        }
        if z.iter().any(|p| chknorm(p, GAMMA1 - BETA)) {
            continue;
        }

        // a = w − c·s2: its low bits must not reveal the secret either.
        let mut a = [Polynomial::ZERO; K];
        for (i, p) in a.iter_mut().enumerate() {
            let mut cs2 = c.pointwise_mont(&key.s2_hat[i]);
            cs2.invntt_tomont();
            canonicalize(&mut cs2);
            *p = w[i].sub(&cs2);
            canonicalize(p);
        }
        let leaked = a
            .iter()
            .any(|p| (0..MLDSA_N).any(|i| low_bits(p.coeffs[i]).abs() >= GAMMA2 - BETA));
        if leaked {
            continue;
        }

        // ct0 = c·t0; a large one would leak through the hint. The bound is
        // on the balanced representatives, so this one must not be
        // canonicalized into `[0, q)` first.
        let mut ct0 = [Polynomial::ZERO; K];
        for (i, p) in ct0.iter_mut().enumerate() {
            *p = c.pointwise_mont(&key.t0_hat[i]);
            p.invntt_tomont();
            p.reduce32();
        }
        if ct0.iter().any(|p| chknorm(p, GAMMA2)) {
            continue;
        }

        // h = MakeHint(−ct0, a + c·t0): the high bits of `a + c·t0` differ
        // from those of `a` exactly where the low bits would overflow.
        let mut hint = [[false; MLDSA_N]; K];
        let mut weight = 0usize;
        for i in 0..K {
            for j in 0..MLDSA_N {
                let b = canonical(a[i].coeffs[j] + ct0[i].coeffs[j]);
                let h = high_bits(a[i].coeffs[j]) != high_bits(b);
                hint[i][j] = h;
                weight += usize::from(h);
            }
        }
        if weight > OMEGA {
            continue;
        }

        // σ = c̃ ‖ z ‖ h
        let mut sig = [0u8; SIG_SIZE];
        sig[..C_TILDE_LEN].copy_from_slice(&c_tilde);
        for (i, p) in z.iter().enumerate() {
            let mut zp = [0i32; MLDSA_N];
            for (v, &c) in zp.iter_mut().zip(p.coeffs.iter()) {
                // BitPack(γ1 − 1, γ1): store `γ1 − z`.
                *v = GAMMA1 - c;
            }
            let from = C_TILDE_LEN + i * Z_POLY_BYTES;
            pack_bits(&zp, 20, &mut sig[from..from + Z_POLY_BYTES]);
        }
        encode_hint(&hint, &mut sig[C_TILDE_LEN + L * Z_POLY_BYTES..]);
        return Ok(sig);
    }
    Err(Error::InvalidInput)
}

/// The hint half of `sigEncode` (FIPS 204 algorithm 26): the positions of
/// the ones, then the running count per polynomial.
fn encode_hint(hint: &[[bool; MLDSA_N]; K], out: &mut [u8]) {
    debug_assert_eq!(out.len(), OMEGA + K);
    out.fill(0);
    let mut index = 0usize;
    for (i, poly) in hint.iter().enumerate() {
        for (j, &h) in poly.iter().enumerate() {
            if h {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[OMEGA + i] = index as u8;
    }
}

// ---------------------------------------------------------------------------
// Verification (FIPS 204 algorithms 8 and 3)
// ---------------------------------------------------------------------------

/// The hint half of `sigDecode`, with the checks of FIPS 204 algorithm 27:
/// the counts are non-decreasing and at most `ω`, the index bytes past the
/// last count are zero, and the positions of each polynomial strictly
/// increase.
fn decode_hint(bytes: &[u8]) -> Option<[[bool; MLDSA_N]; K]> {
    if bytes.len() != OMEGA + K {
        return None;
    }
    let (indices, counts) = bytes.split_at(OMEGA);
    let mut hint = [[false; MLDSA_N]; K];
    let mut start = 0usize;
    let mut end = 0usize;
    for (i, &count) in counts.iter().enumerate() {
        let count = usize::from(count);
        if count < start || count > OMEGA {
            return None;
        }
        end = count;
        let pos = &indices[start..end];
        if pos.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        for &j in pos {
            hint[i][usize::from(j)] = true;
        }
        start = end;
    }
    if indices[end..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(hint)
}

/// `ML-DSA.Verify_internal` (FIPS 204 algorithm 8) on the representative `μ`.
fn verify_mu(pk: &[u8; PK_SIZE], mu: &[u8; MU_SIZE], sig: &[u8; SIG_SIZE]) -> Result<(), Error> {
    let rho = &pk[..32];
    let (c_tilde, rest) = sig.split_at(C_TILDE_LEN);
    let (z_bytes, hint_bytes) = rest.split_at(L * Z_POLY_BYTES);

    // sigDecode: a malformed encoding is an invalid signature.
    let hint = decode_hint(hint_bytes).ok_or(Error::InvalidSignature)?;
    let mut z = [Polynomial::ZERO; L];
    for (i, p) in z.iter_mut().enumerate() {
        let mut zp = [0i32; MLDSA_N];
        unpack_bits(
            &z_bytes[i * Z_POLY_BYTES..(i + 1) * Z_POLY_BYTES],
            20,
            &mut zp,
        );
        for (v, &packed) in p.coeffs.iter_mut().zip(zp.iter()) {
            // The stored value is `γ1 − z`, which is already the balanced
            // representative of `z` (both are below `γ1`): the norm check
            // below must see it, not its `[0, q)` image.
            *v = GAMMA1 - packed;
        }
        if chknorm(p, GAMMA1 - BETA) {
            return Err(Error::InvalidSignature);
        }
    }

    // `2^d · t1` from the verifying key, transformed once.
    let mut t1_hat = [Polynomial::ZERO; K];
    for (row, p) in t1_hat.iter_mut().enumerate() {
        let mut t1 = [0i32; MLDSA_N];
        unpack_bits(
            &pk[32 + row * T1_POLY_BYTES..32 + (row + 1) * T1_POLY_BYTES],
            T1_BITS,
            &mut t1,
        );
        for (v, &r1) in p.coeffs.iter_mut().zip(t1.iter()) {
            *v = canonical(r1 << D);
        }
        p.ntt();
    }

    // c = SampleInBall(c̃); z into the NTT domain.
    let mut c = sample_in_ball(c_tilde);
    c.ntt();
    for p in z.iter_mut() {
        p.ntt();
    }

    // w' = A·z − c·(2^d · t1), one matrix row at a time.
    let mut w = [Polynomial::ZERO; K];
    for (row, p) in w.iter_mut().enumerate() {
        let mut acc = Polynomial::ZERO;
        for col in 0..L {
            let a = rej_ntt_poly(rho, row, col);
            a.pointwise_acc_mont(&z[col], &mut acc);
        }
        acc.reduce32();
        acc.invntt_tomont();
        let mut ct1 = c.pointwise_mont(&t1_hat[row]);
        ct1.invntt_tomont();
        canonicalize(&mut ct1);
        *p = acc.sub(&ct1);
        canonicalize(p);
    }

    // w1' = UseHint(h, w'); re-hash and compare with c̃.
    let mut packed = [0u8; K * W1_POLY_BYTES];
    for (row, p) in w.iter().enumerate() {
        let mut hi = [0i32; MLDSA_N];
        for i in 0..MLDSA_N {
            hi[i] = use_hint(hint[row][i], p.coeffs[i]);
        }
        let from = row * W1_POLY_BYTES;
        pack_bits(&hi, 4, &mut packed[from..from + W1_POLY_BYTES]);
    }
    let mut check = [0u8; C_TILDE_LEN];
    {
        let mut xof = shake256_backend::Xof::new();
        xof.absorb(mu);
        xof.absorb(&packed);
        xof.finish().squeeze(&mut check);
    }
    if check == c_tilde {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

// ---------------------------------------------------------------------------
// Public driver API
// ---------------------------------------------------------------------------

/// `ML-DSA.KeyGen` on a seed: the verifying key `pk = ρ ‖ t1`.
pub fn public_key(seed: &[u8; SEED_SIZE]) -> [u8; PK_SIZE] {
    keygen(seed).pk
}

/// `ML-DSA.Sign`: the signature of `msg` under `ctx`, with the signing
/// randomness `rnd` — all zero for the deterministic variant of FIPS 204,
/// fresh bytes from the registered `Rng` for the hedged one.
pub fn sign(
    seed: &[u8; SEED_SIZE],
    ctx: &[u8],
    msg: &[u8],
    rnd: &[u8; 32],
) -> Result<[u8; SIG_SIZE], Error> {
    if ctx.len() > MAX_CONTEXT_SIZE {
        return Err(Error::InvalidInput);
    }
    let key = keygen(seed);
    let mu = compute_mu(&key.tr, ctx, msg);
    sign_mu(&key, &mu, rnd)
}

/// `ML-DSA.Sign` on a message representative `μ` the caller computed
/// (FIPS 204 section 6.2, external `μ`).
pub fn sign_mu_external(
    seed: &[u8; SEED_SIZE],
    mu: &[u8; MU_SIZE],
    rnd: &[u8; 32],
) -> Result<[u8; SIG_SIZE], Error> {
    let key = keygen(seed);
    sign_mu(&key, mu, rnd)
}

/// `ML-DSA.Verify` of `sig` over `msg` under `ctx`.
pub fn verify(
    pk: &[u8; PK_SIZE],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8; SIG_SIZE],
) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT_SIZE {
        return Err(Error::InvalidInput);
    }
    let mut tr = [0u8; 64];
    shake256(pk, &mut tr);
    let mu = compute_mu(&tr, ctx, msg);
    verify_mu(pk, &mu, sig)
}

/// `ML-DSA.Verify` on a message representative `μ` the caller computed.
pub fn verify_mu_external(
    pk: &[u8; PK_SIZE],
    mu: &[u8; MU_SIZE],
    sig: &[u8; SIG_SIZE],
) -> Result<(), Error> {
    verify_mu(pk, mu, sig)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; SEED_SIZE] {
        let mut s = [0u8; SEED_SIZE];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        s
    }

    #[test]
    fn sizes_match_fips_204_table_2() {
        assert_eq!(SEED_SIZE, 32);
        assert_eq!(PK_SIZE, 1952);
        assert_eq!(SIG_SIZE, 3309);
        assert_eq!(MU_SIZE, 64);
        assert_eq!(MAX_CONTEXT_SIZE, 255);
        assert_eq!(M, 16);
        assert_eq!(GAMMA2, 261888);
        assert_eq!(BETA, 196);
    }

    #[test]
    fn sign_verify_round_trip() {
        let sk = seed();
        let pk = public_key(&sk);
        let msg = b"embassy-crypto ML-DSA round trip";
        let rnd = [0x5au8; 32];

        let sig = sign(&sk, b"ctx", msg, &rnd).unwrap();
        assert!(verify(&pk, b"ctx", msg, &sig).is_ok());

        // Deterministic in the randomness: the same inputs give the same
        // signature, different randomness another one that also verifies.
        let sig2 = sign(&sk, b"ctx", msg, &rnd).unwrap();
        assert_eq!(sig, sig2);
        let hedged = sign(&sk, b"ctx", msg, &[0xa5; 32]).unwrap();
        assert_ne!(sig, hedged);
        assert!(verify(&pk, b"ctx", msg, &hedged).is_ok());

        // Message, context, signature bytes and key are all bound.
        assert_eq!(
            verify(&pk, b"ctx", b"other", &sig),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verify(&pk, b"other", msg, &sig),
            Err(Error::InvalidSignature)
        );
        let mut tampered = sig;
        tampered[100] ^= 1;
        assert_eq!(
            verify(&pk, b"ctx", msg, &tampered),
            Err(Error::InvalidSignature)
        );
        let mut sk2 = seed();
        sk2[0] ^= 1;
        let pk2 = public_key(&sk2);
        assert_eq!(
            verify(&pk2, b"ctx", msg, &sig),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn context_bounds() {
        let sk = seed();
        let pk = public_key(&sk);
        let long = [0u8; 256];
        assert_eq!(sign(&sk, &long, b"m", &[0; 32]), Err(Error::InvalidInput));
        assert_eq!(
            verify(&pk, &long, b"m", &[0u8; SIG_SIZE]),
            Err(Error::InvalidInput)
        );

        let max = [0u8; MAX_CONTEXT_SIZE];
        let sig = sign(&sk, &max, b"m", &[0; 32]).unwrap();
        assert!(verify(&pk, &max, b"m", &sig).is_ok());
    }

    #[test]
    fn external_mu_matches_message_signing() {
        let sk = seed();
        let pk = public_key(&sk);
        let msg = b"external mu";
        let mut tr = [0u8; 64];
        shake256(&pk, &mut tr);
        let mu = compute_mu(&tr, b"ctx", msg);
        let rnd = [7u8; 32];

        let via_msg = sign(&sk, b"ctx", msg, &rnd).unwrap();
        let via_mu = sign_mu_external(&sk, &mu, &rnd).unwrap();
        assert_eq!(via_msg, via_mu);
        assert!(verify_mu_external(&pk, &mu, &via_mu).is_ok());

        let mut other = mu;
        other[0] ^= 1;
        assert_eq!(
            verify_mu_external(&pk, &other, &via_mu),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn hint_encode_decode_round_trip() {
        let mut hint = [[false; MLDSA_N]; K];
        hint[0][3] = true;
        hint[0][200] = true;
        hint[5][255] = true;
        let mut buf = [0u8; OMEGA + K];
        encode_hint(&hint, &mut buf);
        assert_eq!(decode_hint(&buf), Some(hint));
    }

    #[test]
    fn hint_decode_rejects_malformed() {
        // Counts must not decrease.
        let mut h = [0u8; OMEGA + K];
        h[OMEGA] = 5;
        h[OMEGA + 1] = 4;
        assert!(decode_hint(&h).is_none());

        // The total cannot exceed ω.
        let mut h = [0u8; OMEGA + K];
        h[OMEGA + K - 1] = OMEGA as u8 + 1;
        assert!(decode_hint(&h).is_none());

        // Index bytes past the last count must be zero.
        let mut h = [0u8; OMEGA + K];
        h[40] = 1;
        assert!(decode_hint(&h).is_none());

        // Positions inside a polynomial strictly increase.
        let mut h = [0u8; OMEGA + K];
        h[0] = 5;
        h[1] = 5;
        h[OMEGA] = 2;
        assert!(decode_hint(&h).is_none());
    }
}
