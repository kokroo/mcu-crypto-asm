//! Fast constant-time NIST P-256 / P-384 field arithmetic for 32-bit MCUs.
//!
//! # Why this exists
//!
//! Hand-optimised P-256 for Cortex-M4 already exists (Emill/P256-Cortex-M4,
//! MIT). Nothing comparable exists for **P-384 on any MCU**, or for **Xtensa
//! LX7** (ESP32-S2/S3), which has no ECC accelerator at all.
//!
//! # Design
//!
//! The performance of an ECC implementation on a 32-bit MCU is decided almost
//! entirely by one operation: modular multiplication. The assembly surface
//! provides hand-optimized `mul_mont`, `sqr_mont`, `add_mod`, and `sub_mod`.
//! Point arithmetic, the scalar-multiplication ladder, ECDH, and ECDSA are
//! portable Rust shared by every curve and every target.
//!
//! Representation is Montgomery form with CIOS reduction. Both NIST primes
//! satisfy `p ≡ -1 (mod 2^32)`, so `n0' = -p^-1 mod 2^32 == 1` and the
//! per-word reduction multiplier is free. `gen/gen_params.py` asserts this.
//!
//! # Constant time
//!
//! No operation branches on, or indexes memory by, a secret. Verified three
//! ways, because no single method sufficed: a static audit of the generated
//! assembly (`tests/constant_time.rs`), cycle-accurate measurement on real
//! hardware (`harness/src/bin/ct.rs`), and diffing executed instruction traces
//! (`harness/src/bin/scantrace.rs`).
//!
//! ⚠ The `core::hint::black_box` calls on masks and flags are **load bearing**:
//! without them LLVM compiles the constant-time table scan into an early-exit
//! search whose trip count is the secret digit. See the README before editing
//! them.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![allow(clippy::needless_range_loop)]

#[cfg(any(
    feature = "embassy-crypto-md5",
    feature = "embassy-crypto-sha1",
    feature = "embassy-crypto-sha224",
    feature = "embassy-crypto-sha256",
    feature = "embassy-crypto-sha384",
    feature = "embassy-crypto-sha512",
    feature = "embassy-crypto-sha512-224",
    feature = "embassy-crypto-sha512-256",
    feature = "embassy-crypto-hmac-sha1",
    feature = "embassy-crypto-hmac-sha224",
    feature = "embassy-crypto-hmac-sha256",
    feature = "embassy-crypto-hmac-sha384",
    feature = "embassy-crypto-hmac-sha512",
    feature = "embassy-crypto-hmac-sha512-224",
    feature = "embassy-crypto-hmac-sha512-256",
    feature = "embassy-crypto-aes128-ecb",
    feature = "embassy-crypto-aes128-cbc",
    feature = "embassy-crypto-aes128-ctr",
    feature = "embassy-crypto-aes128-gcm",
    feature = "embassy-crypto-aes128-ccm",
    feature = "embassy-crypto-aes128-cmac",
    feature = "embassy-crypto-aes256-ecb",
    feature = "embassy-crypto-aes256-cbc",
    feature = "embassy-crypto-aes256-ctr",
    feature = "embassy-crypto-aes256-gcm",
    feature = "embassy-crypto-aes256-ccm",
    feature = "embassy-crypto-aes256-cmac",
    feature = "embassy-crypto-p256-arith",
    feature = "embassy-crypto-p256-ecdh",
    feature = "embassy-crypto-p256-ecdsa",
    feature = "embassy-crypto-p384-arith",
    feature = "embassy-crypto-p384-ecdh",
    feature = "embassy-crypto-p384-ecdsa",
    feature = "embassy-crypto-chacha8",
    feature = "embassy-crypto-chacha12",
    feature = "embassy-crypto-chacha20",
    feature = "embassy-crypto-chacha8-poly1305",
    feature = "embassy-crypto-chacha12-poly1305",
    feature = "embassy-crypto-chacha20-poly1305",
    feature = "embassy-crypto-x25519",
    feature = "embassy-crypto-ed25519",
    feature = "embassy-crypto-poly1305",
    feature = "embassy-crypto-chacha20-djb",
    feature = "embassy-crypto-ml-kem-768",
))]
pub mod embassy;

pub mod aes;
pub mod backend;
pub mod chacha20;
pub mod chacha_poly;
pub mod comb_tables;
pub mod curve25519;
pub mod keccak;
pub mod mlkem;
pub mod mlkem768;
pub mod params;
pub mod poly1305;
pub mod rsa;
pub mod secp256k1;
pub use mlkem as kyber;
pub mod mldsa;
pub use mldsa as dilithium;
pub mod ghash;
pub mod sha512;

pub mod ecdh;
pub mod ecdsa;
mod fe;
mod point;
pub mod scalar;
pub use fe::{Fe, Params};
pub use point::{CurveParams, Point, PointJacobian};
pub use scalar::Scalar;

/// P-256 (secp256r1) field arithmetic.
pub mod p256 {
    use crate::{params::p256 as c, Fe, Params};

    /// Number of 32-bit limbs in a P-256 field element.
    pub const N: usize = c::N;

    /// Field parameters for P-256.
    pub const FIELD: Params = Params {
        n: c::N,
        p: &c::P,
        n0inv: c::N0INV,
        r2: &c::R2_MONT,
        one: &c::R_MONT,
    };

    /// A P-256 field element in Montgomery form.
    pub type FeP256 = Fe<{ c::N }>;

    /// A point on P-256 in Jacobian coordinates.
    pub type PointJacobianP256 = crate::PointJacobian<{ c::N }>;

    /// A point on P-256.
    pub type PointP256 = crate::Point<{ c::N }>;

    /// Curve parameters for P-256.
    pub const CURVE: crate::CurveParams = crate::CurveParams {
        field: FIELD,
        b_mont: &c::B_MONT,
        gx_mont: &c::GX_MONT,
        gy_mont: &c::GY_MONT,
        order: &c::ORDER,
        order_n0inv: c::ORDER_N0INV,
        order_r2: &c::ORDER_R2_MONT,
        order_r: &c::ORDER_R_MONT,
    };

    /// Construct a field element from a plain (non-Montgomery) integer.
    pub fn from_int(limbs: &[u32; N]) -> FeP256 {
        Fe::from_int(&FIELD, limbs)
    }

    /// Fast Montgomery modular multiplication: `out = a * b * R^-1 mod p`.
    #[inline(always)]
    pub fn mul_mont(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::emill_p256_mul_mont(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::portable::mul_mont(a, b, FIELD.p, FIELD.n0inv, &mut port_out);
        *out = port_out;
    }

    /// Fast Montgomery modular squaring: `out = a^2 * R^-1 mod p`.
    #[inline(always)]
    pub fn sqr_mont(out: &mut [u32; N], a: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::emill_p256_sqr_mont(out.as_mut_ptr(), a.as_ptr());
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::sqr_mont(a, FIELD.p, FIELD.n0inv, &mut port_out);
        *out = port_out;
    }

    /// Fast modular addition: `out = (a + b) mod p`.
    #[inline(always)]
    pub fn add_mod(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::emill_p256_add_mod(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::add_mod_n(a, b, FIELD.p, &mut port_out);
        *out = port_out;
    }

    /// Fast modular subtraction: `out = (a - b) mod p`.
    #[inline(always)]
    pub fn sub_mod(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::emill_p256_sub_mod(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::sub_mod_n(a, b, FIELD.p, &mut port_out);
        *out = port_out;
    }

    /// `k * G` via the compile-time comb table. Much faster than the general
    /// [`crate::Point::mul_scalar`], but only valid for the base point.
    pub fn mul_base(k: &[u32; N]) -> PointP256 {
        #[cfg(nistp_asm_cm4)]
        {
            if k.iter().all(|&w| w == 0) {
                return PointP256::identity(&FIELD);
            }
            let mut x_mont = [0u32; N];
            let mut y_mont = [0u32; N];
            crate::backend::cortex_m4::p256::scalarmult_fixed_base(&mut x_mont, &mut y_mont, k);
            return PointP256 {
                x: FeP256::from_mont_limbs(x_mont),
                y: FeP256::from_mont_limbs(y_mont),
                z: FeP256::from_mont_limbs(crate::backend::cortex_m4::p256::ONE_MONTGOMERY),
            };
        }
        #[allow(unreachable_code)]
        crate::Point::mul_base(&CURVE, k, &crate::comb_tables::P256_COMB, COMB_D, COMB_T)
    }

    /// Bits per comb block for this curve.
    pub const COMB_D: usize = crate::comb_tables::P256_COMB_D;

    /// Number of comb tables for this curve.
    pub const COMB_T: usize = crate::comb_tables::P256_COMB_T;

    /// SEC1 public key from a private scalar.
    pub fn derive_public_key(secret: &[u8], out: &mut [u8]) -> Result<(), crate::ecdh::Error> {
        #[cfg(nistp_asm_cm4)]
        {
            return crate::backend::cortex_m4::p256::derive_public_key(secret, out);
        }
        #[allow(unreachable_code)]
        crate::ecdh::derive_public_key::<N>(
            &CURVE,
            secret,
            out,
            &crate::comb_tables::P256_COMB,
            COMB_D,
            COMB_T,
        )
    }

    /// A P-256 scalar element in Montgomery form.
    pub type ScalarP256 = crate::Scalar<{ c::N }>;

    /// SEC1 compressed public key from a private scalar (0x02/0x03 || x).
    pub fn derive_public_key_compressed(
        secret: &[u8],
        out: &mut [u8],
    ) -> Result<(), crate::ecdh::Error> {
        #[cfg(nistp_asm_cm4)]
        {
            return crate::backend::cortex_m4::p256::derive_public_key_compressed(secret, out);
        }
        #[allow(unreachable_code)]
        crate::ecdh::derive_public_key_compressed::<N>(
            &CURVE,
            secret,
            out,
            &crate::comb_tables::P256_COMB,
            COMB_D,
            COMB_T,
        )
    }

    /// Decode a point from a SEC1 octet string (uncompressed 0x04 or compressed 0x02/0x03).
    pub fn decode_point(bytes: &[u8]) -> Result<PointP256, crate::ecdh::Error> {
        PointP256::decode(&CURVE, bytes)
    }

    /// Decompress an affine point from x-coordinate and parity bit of y.
    pub fn decompress_point(x_limbs: &[u32; N], y_is_odd: bool) -> Option<PointP256> {
        #[cfg(nistp_asm_cm4)]
        {
            if let Some(y) = crate::backend::cortex_m4::p256::decompress_point(x_limbs, y_is_odd) {
                return Some(PointP256 {
                    x: Fe::from_int(&FIELD, x_limbs),
                    y: Fe::from_int(&FIELD, &y),
                    z: Fe::from_mont_limbs(crate::backend::cortex_m4::p256::ONE_MONTGOMERY),
                });
            } else {
                return None;
            }
        }
        #[allow(unreachable_code)]
        PointP256::decompress(&CURVE, x_limbs, y_is_odd)
    }

    /// ECDH for P-256.
    pub mod ecdh {
        use super::*;

        /// Compute ECDH shared secret: computes the x-coordinate of `secret * peer_pk`.
        pub fn shared_secret(
            secret: &[u8],
            peer_pk: &[u8],
            out: &mut [u8],
        ) -> Result<(), crate::ecdh::Error> {
            #[cfg(nistp_asm_cm4)]
            {
                return crate::backend::cortex_m4::p256::ecdh_shared_secret(secret, peer_pk, out);
            }
            #[allow(unreachable_code)]
            crate::ecdh::shared_secret::<N>(&CURVE, secret, peer_pk, out)
        }
    }

    /// ECDSA for P-256.
    pub mod ecdsa {
        use super::*;

        /// Verify an ECDSA signature `(r, s)` against public key `pk` and message hash `msg_hash`.
        pub fn verify(
            pk: &[u8],
            msg_hash: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<(), crate::ecdsa::Error> {
            #[cfg(nistp_asm_cm4)]
            {
                return crate::backend::cortex_m4::p256::verify(pk, msg_hash, r, s);
            }
            #[allow(unreachable_code)]
            crate::ecdsa::verify::<N>(
                &CURVE,
                pk,
                msg_hash,
                r,
                s,
                &crate::comb_tables::P256_COMB,
                COMB_D,
                COMB_T,
            )
        }

        /// Sign a message hash `msg_hash` with private key `sk` and nonce `k_nonce`.
        pub fn sign(
            sk: &[u8],
            msg_hash: &[u8],
            k_nonce: &[u8],
            out_r: &mut [u8],
            out_s: &mut [u8],
        ) -> Result<(), crate::ecdsa::Error> {
            #[cfg(nistp_asm_cm4)]
            {
                return crate::backend::cortex_m4::p256::sign(sk, msg_hash, k_nonce, out_r, out_s);
            }
            #[allow(unreachable_code)]
            crate::ecdsa::sign::<N>(
                &CURVE,
                sk,
                msg_hash,
                k_nonce,
                &crate::comb_tables::P256_COMB,
                COMB_D,
                COMB_T,
                out_r,
                out_s,
            )
        }
    }
}

/// P-384 (secp384r1) field arithmetic.
pub mod p384 {
    use crate::{params::p384 as c, Fe, Params};

    /// Number of 32-bit limbs in a P-384 field element.
    pub const N: usize = c::N;

    /// Field parameters for P-384.
    pub const FIELD: Params = Params {
        n: c::N,
        p: &c::P,
        n0inv: c::N0INV,
        r2: &c::R2_MONT,
        one: &c::R_MONT,
    };

    /// A P-384 field element in Montgomery form.
    pub type FeP384 = Fe<{ c::N }>;

    /// A point on P-384 in Jacobian coordinates.
    pub type PointJacobianP384 = crate::PointJacobian<{ c::N }>;

    /// A point on P-384.
    pub type PointP384 = crate::Point<{ c::N }>;

    /// Curve parameters for P-384.
    pub const CURVE: crate::CurveParams = crate::CurveParams {
        field: FIELD,
        b_mont: &c::B_MONT,
        gx_mont: &c::GX_MONT,
        gy_mont: &c::GY_MONT,
        order: &c::ORDER,
        order_n0inv: c::ORDER_N0INV,
        order_r2: &c::ORDER_R2_MONT,
        order_r: &c::ORDER_R_MONT,
    };

    /// Construct a field element from a plain (non-Montgomery) integer.
    pub fn from_int(limbs: &[u32; N]) -> FeP384 {
        Fe::from_int(&FIELD, limbs)
    }

    /// Fast Montgomery modular multiplication: `out = a * b * R^-1 mod p`.
    #[inline(always)]
    pub fn mul_mont(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::nistp_mul_mont_12(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                    FIELD.p.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::portable::mul_mont(a, b, FIELD.p, FIELD.n0inv, &mut port_out);
        *out = port_out;
    }

    /// Fast Montgomery modular squaring: `out = a^2 * R^-1 mod p`.
    #[inline(always)]
    pub fn sqr_mont(out: &mut [u32; N], a: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::nistp_sqr_mont_12(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    FIELD.p.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::sqr_mont(a, FIELD.p, FIELD.n0inv, &mut port_out);
        *out = port_out;
    }

    /// Fast modular addition: `out = (a + b) mod p`.
    #[inline(always)]
    pub fn add_mod(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::nistp_add_mod_12(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                    FIELD.p.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::add_mod_n(a, b, FIELD.p, &mut port_out);
        *out = port_out;
    }

    /// Fast modular subtraction: `out = (a - b) mod p`.
    #[inline(always)]
    pub fn sub_mod(out: &mut [u32; N], a: &[u32; N], b: &[u32; N]) {
        #[cfg(nistp_asm_cm4)]
        {
            unsafe {
                crate::backend::cortex_m4::nistp_sub_mod_12(
                    out.as_mut_ptr(),
                    a.as_ptr(),
                    b.as_ptr(),
                    FIELD.p.as_ptr(),
                );
            }
            return;
        }
        #[allow(unreachable_code)]
        let mut port_out = [0u32; N];
        crate::backend::sub_mod_n(a, b, FIELD.p, &mut port_out);
        *out = port_out;
    }

    /// `k * G` via the compile-time comb table. Much faster than the general
    /// [`crate::Point::mul_scalar`], but only valid for the base point.
    pub fn mul_base(k: &[u32; N]) -> PointP384 {
        crate::Point::mul_base(&CURVE, k, &crate::comb_tables::P384_COMB, COMB_D, COMB_T)
    }

    /// Bits per comb block for this curve.
    pub const COMB_D: usize = crate::comb_tables::P384_COMB_D;

    /// Number of comb tables for this curve.
    pub const COMB_T: usize = crate::comb_tables::P384_COMB_T;

    /// SEC1 public key from a private scalar.
    pub fn derive_public_key(secret: &[u8], out: &mut [u8]) -> Result<(), crate::ecdh::Error> {
        crate::ecdh::derive_public_key::<N>(
            &CURVE,
            secret,
            out,
            &crate::comb_tables::P384_COMB,
            COMB_D,
            COMB_T,
        )
    }

    /// A P-384 scalar element in Montgomery form.
    pub type ScalarP384 = crate::Scalar<{ c::N }>;

    /// SEC1 compressed public key from a private scalar (0x02/0x03 || x).
    pub fn derive_public_key_compressed(
        secret: &[u8],
        out: &mut [u8],
    ) -> Result<(), crate::ecdh::Error> {
        crate::ecdh::derive_public_key_compressed::<N>(
            &CURVE,
            secret,
            out,
            &crate::comb_tables::P384_COMB,
            COMB_D,
            COMB_T,
        )
    }

    /// Decode a point from a SEC1 octet string (uncompressed 0x04 or compressed 0x02/0x03).
    pub fn decode_point(bytes: &[u8]) -> Result<PointP384, crate::ecdh::Error> {
        PointP384::decode(&CURVE, bytes)
    }

    /// Decompress an affine point from x-coordinate and parity bit of y.
    pub fn decompress_point(x_limbs: &[u32; N], y_is_odd: bool) -> Option<PointP384> {
        PointP384::decompress(&CURVE, x_limbs, y_is_odd)
    }

    /// ECDH for P-384.
    pub mod ecdh {
        use super::*;

        /// Compute ECDH shared secret: computes the x-coordinate of `secret * peer_pk`.
        pub fn shared_secret(
            secret: &[u8],
            peer_pk: &[u8],
            out: &mut [u8],
        ) -> Result<(), crate::ecdh::Error> {
            crate::ecdh::shared_secret::<N>(&CURVE, secret, peer_pk, out)
        }
    }

    /// ECDSA for P-384.
    pub mod ecdsa {
        use super::*;

        /// Verify an ECDSA signature `(r, s)` against public key `pk` and message hash `msg_hash`.
        pub fn verify(
            pk: &[u8],
            msg_hash: &[u8],
            r: &[u8],
            s: &[u8],
        ) -> Result<(), crate::ecdsa::Error> {
            crate::ecdsa::verify::<N>(
                &CURVE,
                pk,
                msg_hash,
                r,
                s,
                &crate::comb_tables::P384_COMB,
                COMB_D,
                COMB_T,
            )
        }

        /// Sign a message hash `msg_hash` with private key `sk` and nonce `k_nonce`.
        pub fn sign(
            sk: &[u8],
            msg_hash: &[u8],
            k_nonce: &[u8],
            out_r: &mut [u8],
            out_s: &mut [u8],
        ) -> Result<(), crate::ecdsa::Error> {
            crate::ecdsa::sign::<N>(
                &CURVE,
                sk,
                msg_hash,
                k_nonce,
                &crate::comb_tables::P384_COMB,
                COMB_D,
                COMB_T,
                out_r,
                out_s,
            )
        }
    }
}
