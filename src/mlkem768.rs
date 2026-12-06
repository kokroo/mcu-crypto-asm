//! ML-KEM-768 (FIPS 203) key encapsulation mechanism.
//!
//! The lattice core (NTT, ring arithmetic) lives in [`crate::mlkem`]; this
//! module adds the KEM: key generation from a seed pair, deterministic
//! encapsulation, and decapsulation with the implicit-rejection behaviour
//! FIPS 203 prescribes. Byte layouts follow FIPS 203 Table 2:
//!
//! | object | size |
//! |---|---|
//! | encapsulation key `ek = NTT(t) ‖ ρ` | [`PUBLICKEYBYTES`] (1184) |
//! | decapsulation key `dk = NTT(s) ‖ ek ‖ H(ek) ‖ z` | [`SECRETKEYBYTES`] (2400) |
//! | ciphertext `c = compress(u) ‖ compress(v)` | [`CIPHERTEXTBYTES`] (1088) |
//! | shared secret | [`SHAREDSECRETBYTES`] (32) |
//!
//! # SHA-3 / SHA-3 XOF backends
//!
//! Like the Ed25519 code's SHA-512 selection: with this crate's own SHA-3
//! and SHAKE driver features registered, ML-KEM hashes directly with this
//! crate's Keccak implementation. When the `embassy-crypto-ml-kem-768`
//! driver is enabled but a SHA-3/SHAKE driver feature is not, the hashes go
//! through the embassy-crypto global drivers instead — so a hardware driver
//! registered elsewhere in the tree (e.g. embassy-stm32's hash peripheral)
//! serves ML-KEM rather than this crate's software Keccak.

use crate::mlkem::{Polynomial, KYBER_N, KYBER_POLYBYTES, KYBER_Q, KYBER_SYMBYTES};

/// Module rank `k` of ML-KEM-768.
pub const KYBER_K: usize = 3;
/// Centered binomial parameter `η1 = η2 = 2` for ML-KEM-768.
pub const KYBER_ETA: usize = 2;
/// Bits per coefficient of the compressed `u` component (`d_u = 10`).
pub const KYBER_DU: usize = 10;
/// Bits per coefficient of the compressed `v` component (`d_v = 4`).
pub const KYBER_DV: usize = 4;

/// Size of a serialized polynomial vector (3 · 384).
pub const KYBER_POLYVECBYTES: usize = KYBER_K * KYBER_POLYBYTES;
/// Size of an encapsulation key: `NTT(t) ‖ ρ` (1184).
pub const PUBLICKEYBYTES: usize = KYBER_POLYVECBYTES + KYBER_SYMBYTES;
/// Size of a decapsulation key: `NTT(s) ‖ ek ‖ H(ek) ‖ z` (2400).
pub const SECRETKEYBYTES: usize = KYBER_POLYVECBYTES + PUBLICKEYBYTES + 2 * KYBER_SYMBYTES;
/// Size of the compressed `u` vector (3 · 320).
pub const POLYVEC_COMPRESSEDBYTES: usize = KYBER_K * 320;
/// Size of the compressed `v` polynomial (128).
pub const POLY_COMPRESSEDBYTES: usize = KYBER_N / 2;
/// Size of a ciphertext: `compress(u) ‖ compress(v)` (1088).
pub const CIPHERTEXTBYTES: usize = POLYVEC_COMPRESSEDBYTES + POLY_COMPRESSEDBYTES;
/// Size of the shared secret (32).
pub const SHAREDSECRETBYTES: usize = 32;

/// Offset of `H(ek)` in the decapsulation key: `‖NTT(s)‖ + ‖ek‖` (2336).
const H_OFFSET: usize = KYBER_POLYVECBYTES + PUBLICKEYBYTES;

/// Error returned when an encapsulation or decapsulation key fails the
/// validity checks of FIPS 203 sections 7.2 and 7.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// The (encapsulation) key is malformed: a coefficient of `NTT(t)` is not
    /// below `q`, or the `H(ek)` stored in the decapsulation key does not
    /// match `ek`.
    InvalidKey,
}

// ---------------------------------------------------------------------------
// SHA-3 / SHAKE backends (see the module documentation)
// ---------------------------------------------------------------------------

#[cfg(not(all(
    feature = "embassy-crypto-ml-kem-768",
    not(feature = "embassy-crypto-sha3-256")
)))]
use crate::keccak::sha3_256;

#[cfg(all(
    feature = "embassy-crypto-ml-kem-768",
    not(feature = "embassy-crypto-sha3-256")
))]
#[inline]
fn sha3_256(msg: &[u8]) -> [u8; 32] {
    embassy_crypto::Sha3_256::digest(msg)
}

#[cfg(not(all(
    feature = "embassy-crypto-ml-kem-768",
    not(feature = "embassy-crypto-sha3-512")
)))]
use crate::keccak::sha3_512;

#[cfg(all(
    feature = "embassy-crypto-ml-kem-768",
    not(feature = "embassy-crypto-sha3-512")
))]
#[inline]
fn sha3_512(msg: &[u8]) -> [u8; 64] {
    embassy_crypto::Sha3_512::digest(msg)
}

/// SHAKE128: absorb, then squeeze the output stream incrementally (the
/// matrix sampler pulls three bytes at a time through its rejection loop).
#[cfg(not(all(
    feature = "embassy-crypto-ml-kem-768",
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
    feature = "embassy-crypto-ml-kem-768",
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

/// SHAKE256: used one-shot (the PRF and the implicit-rejection KDF).
#[cfg(not(all(
    feature = "embassy-crypto-ml-kem-768",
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
    feature = "embassy-crypto-ml-kem-768",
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
// Sampling (FIPS 203 algorithms 8, 12 and 13)
// ---------------------------------------------------------------------------

/// `SampleNTT(XOF(ρ ‖ j ‖ i))`: 256 uniform coefficients below `q`, by
/// rejection sampling of the XOF stream in 12-bit pairs (reference
/// `rej_uniform`). The result is the `i`-th row's `j`-th polynomial of `Â`,
/// already in NTT domain.
fn sample_matrix_poly(rho: &[u8], col: u8, row: u8) -> Polynomial {
    let mut xof = shake128_backend::Xof::new();
    xof.absorb(rho);
    xof.absorb(&[col]);
    xof.absorb(&[row]);
    let mut reader = xof.finish();

    let mut out = Polynomial::ZERO;
    let mut ctr = 0usize;
    let mut buf = [0u8; 3];
    while ctr < KYBER_N {
        reader.squeeze(&mut buf);
        let v0 = (buf[0] as u16 | ((buf[1] as u16) << 8)) & 0x0FFF;
        let v1 = ((buf[1] as u16) >> 4 | ((buf[2] as u16) << 4)) & 0x0FFF;
        if v0 < KYBER_Q as u16 {
            out.coeffs[ctr] = v0 as i16;
            ctr += 1;
        }
        if ctr < KYBER_N && v1 < KYBER_Q as u16 {
            out.coeffs[ctr] = v1 as i16;
            ctr += 1;
        }
    }
    out
}

/// `SamplePolyCBD_η(PRF(σ, nonce))`: centered binomial noise from SHAKE256.
fn sample_noise(sigma: &[u8], nonce: u8) -> Polynomial {
    let mut input = [0u8; KYBER_SYMBYTES + 1];
    input[..KYBER_SYMBYTES].copy_from_slice(sigma);
    input[KYBER_SYMBYTES] = nonce;
    let mut buf = [0u8; KYBER_ETA * KYBER_N / 4];
    shake256(&input, &mut buf);
    cbd2(&buf)
}

/// Centered binomial distribution with `η = 2`, four bits per coefficient.
fn cbd2(buf: &[u8]) -> Polynomial {
    let mut out = Polynomial::ZERO;
    for i in 0..KYBER_N / 8 {
        let t = u32::from_le_bytes([buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3]]);
        let d = (t & 0x5555_5555).wrapping_add((t >> 1) & 0x5555_5555);
        for j in 0..8 {
            let a = (d >> (4 * j)) & 0x3;
            let b = (d >> (4 * j + 2)) & 0x3;
            out.coeffs[8 * i + j] = a as i16 - b as i16;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Compression, message encoding and serialization
// ---------------------------------------------------------------------------

/// Map a coefficient into `[0, q)` without branches (for the secret paths).
#[inline]
fn to_positive(c: i16) -> i16 {
    c + ((c >> 15) & KYBER_Q)
}

/// `compress_4`: 256 coefficients into 128 bytes.
fn compress4(p: &Polynomial, out: &mut [u8]) {
    for i in 0..KYBER_N / 8 {
        let mut t = [0u8; 8];
        for j in 0..8 {
            let u = to_positive(p.coeffs[8 * i + j]) as u32;
            // floor((2^4·u + ⌊q/2⌋) / q) mod 2^4, as a multiply-shift.
            let d0 = ((u << 4) + 1665).wrapping_mul(80635) >> 28;
            t[j] = (d0 & 0xF) as u8;
        }
        out[4 * i] = t[0] | (t[1] << 4);
        out[4 * i + 1] = t[2] | (t[3] << 4);
        out[4 * i + 2] = t[4] | (t[5] << 4);
        out[4 * i + 3] = t[6] | (t[7] << 4);
    }
}

/// `decompress_4`: 128 bytes into 256 coefficients.
fn decompress4(bytes: &[u8]) -> Polynomial {
    let mut out = Polynomial::ZERO;
    for i in 0..KYBER_N / 8 {
        let b0 = bytes[4 * i] as u32;
        let b1 = bytes[4 * i + 1] as u32;
        let b2 = bytes[4 * i + 2] as u32;
        let b3 = bytes[4 * i + 3] as u32;
        out.coeffs[8 * i] = (((b0 & 15) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 1] = (((b0 >> 4) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 2] = (((b1 & 15) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 3] = (((b1 >> 4) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 4] = (((b2 & 15) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 5] = (((b2 >> 4) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 6] = (((b3 & 15) * KYBER_Q as u32 + 8) >> 4) as i16;
        out.coeffs[8 * i + 7] = (((b3 >> 4) * KYBER_Q as u32 + 8) >> 4) as i16;
    }
    out
}

/// `compress_10`: 256 coefficients into 320 bytes.
fn compress10(p: &Polynomial, out: &mut [u8]) {
    for j in 0..KYBER_N / 4 {
        let mut t = [0u16; 4];
        for k in 0..4 {
            let u = to_positive(p.coeffs[4 * j + k]) as u64;
            let d0 = ((u << 10) + 1665).wrapping_mul(1_290_167) >> 32;
            t[k] = (d0 & 0x3FF) as u16;
        }
        out[5 * j] = t[0] as u8;
        out[5 * j + 1] = ((t[0] >> 8) | ((t[1] & 0x3F) << 2)) as u8;
        out[5 * j + 2] = (((t[1] >> 6) | ((t[2] & 0x0F) << 4)) & 0xFF) as u8;
        out[5 * j + 3] = (((t[2] >> 4) | ((t[3] & 0x03) << 6)) & 0xFF) as u8;
        out[5 * j + 4] = (t[3] >> 2) as u8;
    }
}

/// `decompress_10`: 320 bytes into 256 coefficients.
fn decompress10(bytes: &[u8]) -> Polynomial {
    let mut out = Polynomial::ZERO;
    for j in 0..KYBER_N / 4 {
        let a0 = bytes[5 * j] as u32;
        let a1 = bytes[5 * j + 1] as u32;
        let a2 = bytes[5 * j + 2] as u32;
        let a3 = bytes[5 * j + 3] as u32;
        let a4 = bytes[5 * j + 4] as u32;
        let q = KYBER_Q as u32;
        out.coeffs[4 * j] = (((a0 | ((a1 & 0x03) << 8)) * q + 512) >> 10) as i16;
        out.coeffs[4 * j + 1] = ((((a1 >> 2) | ((a2 & 0x0F) << 6)) * q + 512) >> 10) as i16;
        out.coeffs[4 * j + 2] = ((((a2 >> 4) | ((a3 & 0x3F) << 4)) * q + 512) >> 10) as i16;
        out.coeffs[4 * j + 3] = ((((a3 >> 6) | ((a4 & 0xFF) << 2)) * q + 512) >> 10) as i16;
    }
    out
}

/// `MessageEncode`: 32 message bytes into a polynomial (bit `j` of byte `i`
/// maps coefficient `8i + j` to `⌈q/2⌉` or `0`).
fn frommsg(msg: &[u8; 32]) -> Polynomial {
    let mut out = Polynomial::ZERO;
    for i in 0..32 {
        for j in 0..8 {
            out.coeffs[8 * i + j] = (((msg[i] >> j) & 1) as i16) * ((KYBER_Q + 1) / 2);
        }
    }
    out
}

/// `MessageDecode`: the coefficient-wise rounding inverse of [`frommsg`].
fn tomsg(p: &Polynomial) -> [u8; 32] {
    let mut msg = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for j in 0..8 {
            let t = ((to_positive(p.coeffs[8 * i + j]) as u32) << 1) + 1665;
            let bit = (t.wrapping_mul(80635) >> 28) & 1;
            byte |= (bit as u8) << j;
        }
        msg[i] = byte;
    }
    msg
}

/// Serialize one polynomial of `NTT(t)` / `NTT(s)` (12 bits per coefficient).
fn poly_to_bytes(p: &Polynomial) -> [u8; KYBER_POLYBYTES] {
    let mut p = *p;
    // For negative multiples of q, the assembly Barrett reduction can leave
    // +q. A second reduction maps it to zero, giving the canonical
    // representatives required for key serialization (as in pqm4's
    // poly_tobytes). The portable reduction canonicalizes either sign of q.
    p.reduce();
    p.reduce();
    for c in p.coeffs.iter_mut() {
        *c = to_positive(*c);
    }
    let mut out = [0u8; KYBER_POLYBYTES];
    p.to_bytes(&mut out);
    out
}

/// Parse the `i`-th polynomial of a serialized vector (`NTT(s)`, `NTT(t)`).
///
/// The caller passes a slice of `KYBER_K * KYBER_POLYBYTES` bytes, so the
/// chunk is always in bounds.
fn poly_from_bytes(bytes: &[u8], i: usize) -> Polynomial {
    let start = i * KYBER_POLYBYTES;
    let mut buf = [0u8; KYBER_POLYBYTES];
    buf.copy_from_slice(&bytes[start..start + KYBER_POLYBYTES]);
    Polynomial::from_bytes(&buf)
}

// ---------------------------------------------------------------------------
// Constant-time helpers
// ---------------------------------------------------------------------------

/// Constant-time equality of two equal-length byte strings.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut r = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        r |= x ^ y;
    }
    r == 0 && a.len() == b.len()
}

/// Constant-time conditional copy: `dst ← src` when `copy` is true.
fn ct_cmov(dst: &mut [u8], src: &[u8], copy: bool) {
    let mask = (copy as u8).wrapping_neg();
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mask & (*d ^ *s);
    }
}

// ---------------------------------------------------------------------------
// Key generation, encapsulation, decapsulation (FIPS 203 sections 7.1-7.3)
// ---------------------------------------------------------------------------

/// FIPS 203 section 7.2: every coefficient of `NTT(t)` in the encapsulation
/// key must be below `q`.
fn check_ek(ek: &[u8]) -> Result<(), KemError> {
    for i in 0..KYBER_K {
        let p = poly_from_bytes(ek, i);
        for c in p.coeffs.iter() {
            if *c >= KYBER_Q {
                return Err(KemError::InvalidKey);
            }
        }
    }
    Ok(())
}

/// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203 section 7.1): the 2400-byte
/// decapsulation key `NTT(s) ‖ ek ‖ H(ek) ‖ z`.
///
/// Every seed pair is valid, so this is infallible.
pub fn keygen(d: &[u8; 32], z: &[u8; 32]) -> [u8; SECRETKEYBYTES] {
    // (ρ, σ) ← G(d ‖ k)
    let mut g_in = [0u8; KYBER_SYMBYTES + 1];
    g_in[..KYBER_SYMBYTES].copy_from_slice(d);
    g_in[KYBER_SYMBYTES] = KYBER_K as u8;
    let gr = sha3_512(&g_in);
    let (rho, sigma) = gr.split_at(KYBER_SYMBYTES);

    // ŝ = NTT(s), with s the three η1-noise polynomials.
    let mut s = [Polynomial::ZERO; KYBER_K];
    for (i, p) in s.iter_mut().enumerate() {
        *p = sample_noise(sigma, i as u8);
        p.ntt();
        p.reduce();
    }

    let mut dk = [0u8; SECRETKEYBYTES];
    for (i, p) in s.iter().enumerate() {
        let bytes = poly_to_bytes(p);
        dk[i * KYBER_POLYBYTES..(i + 1) * KYBER_POLYBYTES].copy_from_slice(&bytes);
    }

    // t = A·s + e, one row at a time: invNTT(Â_row ∘ ŝ) + e, then NTT back.
    for row in 0..KYBER_K {
        let mut prod = sample_matrix_poly(rho, 0, row as u8).basemul(&s[0]);
        for col in 1..KYBER_K {
            sample_matrix_poly(rho, col as u8, row as u8).basemul_acc(&s[col], &mut prod);
        }
        prod.invntt();
        prod.reduce();
        let e = sample_noise(sigma, (KYBER_K + row) as u8);
        prod = prod.add(&e);
        prod.reduce();
        prod.ntt();
        prod.reduce();

        let off = KYBER_POLYVECBYTES + row * KYBER_POLYBYTES;
        let bytes = poly_to_bytes(&prod);
        dk[off..off + KYBER_POLYBYTES].copy_from_slice(&bytes);
    }

    // ek = NTT(t) ‖ ρ (already written above, from KYBER_POLYVECBYTES on),
    // then H(ek) ‖ z.
    let rho_off = KYBER_POLYVECBYTES + KYBER_POLYVECBYTES;
    dk[rho_off..rho_off + KYBER_SYMBYTES].copy_from_slice(rho);
    let h = sha3_256(&dk[KYBER_POLYVECBYTES..H_OFFSET]);
    dk[H_OFFSET..H_OFFSET + KYBER_SYMBYTES].copy_from_slice(&h);
    dk[SECRETKEYBYTES - KYBER_SYMBYTES..].copy_from_slice(z);
    dk
}

/// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203 section 7.3): the ciphertext
/// and shared secret of an encapsulation with the explicit randomness `m`.
///
/// Rejects an encapsulation key that fails the check of FIPS 203 section
/// 7.2 with [`KemError::InvalidKey`].
pub fn encapsulate(
    ek: &[u8; PUBLICKEYBYTES],
    m: &[u8; 32],
) -> Result<([u8; CIPHERTEXTBYTES], [u8; 32]), KemError> {
    check_ek(ek)?;
    let kr = encaps_kr(m, ek);
    let ct = indcpa_enc(
        m,
        ek,
        &kr[32..].try_into().map_err(|_| KemError::InvalidKey)?,
    );
    let mut ss = [0u8; SHAREDSECRETBYTES];
    ss.copy_from_slice(&kr[..SHAREDSECRETBYTES]);
    Ok((ct, ss))
}

/// `(K, r) ← G(m ‖ H(ek))` of `ML-KEM.Encaps_internal`.
fn encaps_kr(m: &[u8; 32], ek: &[u8]) -> [u8; 64] {
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&sha3_256(ek));
    sha3_512(&g_in)
}

/// The CPA-core encryption of `ML-KEM.Encaps_internal`: `u` from the
/// transposed matrix, `v` from `NTT(t)`, both compressed.
fn indcpa_enc(m: &[u8; 32], ek: &[u8; PUBLICKEYBYTES], coins: &[u8; 32]) -> [u8; CIPHERTEXTBYTES] {
    let rho = &ek[KYBER_POLYVECBYTES..];

    // r̂ = NTT(r), r the three η1-noise polynomials.
    let mut r = [Polynomial::ZERO; KYBER_K];
    for (i, p) in r.iter_mut().enumerate() {
        *p = sample_noise(coins, i as u8);
        p.ntt();
        p.reduce();
    }

    let mut ct = [0u8; CIPHERTEXTBYTES];

    // u = invNTT(Âᵀ_row ∘ r̂) + e₁, compressed to 10 bits.
    for i in 0..KYBER_K {
        let mut prod = sample_matrix_poly(rho, i as u8, 0).basemul(&r[0]);
        for j in 1..KYBER_K {
            sample_matrix_poly(rho, i as u8, j as u8).basemul_acc(&r[j], &mut prod);
        }
        prod.invntt();
        prod.reduce();
        let e1 = sample_noise(coins, (KYBER_K + i) as u8);
        prod = prod.add(&e1);
        prod.reduce();
        compress10(&prod, &mut ct[i * 320..(i + 1) * 320]);
    }

    // v = invNTT(NTT(t) ∘ r̂) + e₂ + encode(m), compressed to 4 bits.
    let t0 = poly_from_bytes(&ek[..KYBER_POLYVECBYTES], 0);
    let mut v = t0.basemul(&r[0]);
    for i in 1..KYBER_K {
        let ti = poly_from_bytes(&ek[..KYBER_POLYVECBYTES], i);
        ti.basemul_acc(&r[i], &mut v);
    }
    v.invntt();
    v.reduce();
    let e2 = sample_noise(coins, (2 * KYBER_K) as u8);
    v = v.add(&e2);
    v = v.add(&frommsg(m));
    v.reduce();
    compress4(&v, &mut ct[POLYVEC_COMPRESSEDBYTES..]);

    ct
}

/// `ML-KEM.Decaps_internal(dk, c)` (FIPS 203 section 7.3).
///
/// Checks the decapsulation key (modulus check of the embedded `ek` and the
/// stored `H(ek)`), returning [`KemError::InvalidKey`] if either fails. For
/// a valid key this is total: a ciphertext that does not decrypt yields the
/// implicit-rejection shared secret, not an error.
pub fn decapsulate(
    dk: &[u8; SECRETKEYBYTES],
    ct: &[u8; CIPHERTEXTBYTES],
) -> Result<[u8; SHAREDSECRETBYTES], KemError> {
    let ek: [u8; PUBLICKEYBYTES] = dk[KYBER_POLYVECBYTES..H_OFFSET]
        .try_into()
        .map_err(|_| KemError::InvalidKey)?;
    check_ek(&ek)?;
    let h = sha3_256(&ek);
    if !ct_eq(
        &h,
        &dk[PUBLICKEYBYTES + KYBER_POLYVECBYTES..SECRETKEYBYTES - KYBER_SYMBYTES],
    ) {
        return Err(KemError::InvalidKey);
    }
    let z = &dk[SECRETKEYBYTES - KYBER_SYMBYTES..];

    // m' = ML-KEM.Decaps_kem.CPA(dk_PKE, c).
    let mut mp = Polynomial::ZERO;
    for i in 0..KYBER_K {
        let mut u = decompress10(&ct[i * 320..(i + 1) * 320]);
        u.ntt();
        u.reduce();
        let si = poly_from_bytes(&dk[..KYBER_POLYVECBYTES], i);
        si.basemul_acc(&u, &mut mp);
    }
    mp.invntt();
    mp.reduce();
    let v = decompress4(&ct[POLYVEC_COMPRESSEDBYTES..]);
    let mut mp = v.sub(&mp);
    mp.reduce();
    let m_prime = tomsg(&mp);

    // (K, r) ← G(m' ‖ H(ek)); re-encrypt and compare in constant time.
    let kr = sha3_512(&{
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&m_prime);
        buf[32..].copy_from_slice(&h);
        buf
    });
    let ct2 = indcpa_enc(
        &m_prime,
        &ek,
        &kr[32..].try_into().map_err(|_| KemError::InvalidKey)?,
    );
    let failed = !ct_eq(&ct2, ct);

    // K̄ ← J(z ‖ c) — the implicit-rejection secret.
    let mut kbar = [0u8; SHAREDSECRETBYTES];
    {
        let mut xof = shake256_backend::Xof::new();
        xof.absorb(z);
        xof.absorb(ct);
        xof.finish().squeeze(&mut kbar);
    }

    let mut ss = kbar;
    ct_cmov(&mut ss, &kr[..SHAREDSECRETBYTES], !failed);
    Ok(ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// End-to-end round trip on fixed vectors: keygen from a seed, an
    /// encapsulation with explicit randomness, and decapsulation recovering
    /// the same secret.
    #[test]
    fn roundtrip() {
        let d = [7u8; 32];
        let z = [9u8; 32];
        let dk = keygen(&d, &z);
        let ek: [u8; PUBLICKEYBYTES] = dk[KYBER_POLYVECBYTES..H_OFFSET].try_into().unwrap();

        let m = [0x5Au8; 32];
        let (ct, ss1) = encapsulate(&ek, &m).expect("valid key");
        let ss2 = decapsulate(&dk, &ct).expect("valid key");
        assert_eq!(ss1, ss2, "shared secrets differ");

        // A tampered ciphertext decapsulates to a different secret (implicit
        // rejection), not to an error.
        let mut bad = ct;
        bad[0] ^= 1;
        let ss3 = decapsulate(&dk, &bad).expect("valid key");
        assert_ne!(ss3, ss1, "tampered ciphertext accepted");
    }

    /// Key serialization canonicalizes both signs of q, including the +q
    /// boundary that the Cortex-M4 Barrett reduction can leave behind.
    #[test]
    fn serialization_canonicalizes_q() {
        let mut p = Polynomial::ZERO;
        p.coeffs[..5].copy_from_slice(&[KYBER_Q, -KYBER_Q, 0, -1, KYBER_Q - 1]);
        let bytes = poly_to_bytes(&p);
        let decoded = Polynomial::from_bytes(&bytes);
        assert_eq!(&decoded.coeffs[..5], &[0, 0, 0, KYBER_Q - 1, KYBER_Q - 1]);
    }

    /// The modulus check of FIPS 203 section 7.2 rejects an encapsulation
    /// key with an out-of-range coefficient.
    #[test]
    fn rejects_malformed_ek() {
        let d = [1u8; 32];
        let z = [2u8; 32];
        let dk = keygen(&d, &z);
        let mut ek: [u8; PUBLICKEYBYTES] = dk[KYBER_POLYVECBYTES..H_OFFSET].try_into().unwrap();
        // Force one coefficient of NTT(t) to 0xFFF (> q).
        ek[0] = 0xFF;
        ek[1] = 0x0F;
        let m = [3u8; 32];
        assert_eq!(encapsulate(&ek, &m).unwrap_err(), KemError::InvalidKey);
    }

    /// FIPS 203 section 7.3: a decapsulation key whose stored H(ek) does not
    /// match its ek is rejected.
    #[test]
    fn rejects_tampered_dk_hash() {
        let d = [4u8; 32];
        let z = [5u8; 32];
        let mut dk = keygen(&d, &z);
        let i = PUBLICKEYBYTES + KYBER_POLYVECBYTES;
        dk[i] ^= 1;
        let ct = [0u8; CIPHERTEXTBYTES];
        assert_eq!(decapsulate(&dk, &ct).unwrap_err(), KemError::InvalidKey);
    }
}
