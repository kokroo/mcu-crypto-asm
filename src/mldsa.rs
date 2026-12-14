//! ML-DSA (Dilithium, FIPS 204) Polynomial and Number-Theoretic Transform (NTT) Arithmetic.
//!
//! Hand-written ARM Cortex-M DSP SIMD assembly acceleration for Target 1 (ARMv7E-M / ARMv8-M),
//! based on PQM4 (Markus Krausz / Kannwischer / Rijneveld / Schwabe / Stoffelen).
//!
//! Ring:  = \mathbb{Z}_q[X] / (X^{256} + 1)$, where  = 8380417 = 2^{23} - 2^{13} + 1$ and  = 256$.

#![allow(clippy::needless_range_loop)]

pub const MLDSA_N: usize = 256;
pub const MLDSA_Q: i32 = 8380417;
pub const MLDSA_QINV: i32 = 58728449; // -q^{-1} mod 2^32
pub const MLDSA_D: usize = 13;
pub const MLDSA_ROOT_OF_UNITY: i32 = 1753;

#[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
use core::arch::global_asm;

#[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
global_asm!(include_str!("../asm/cortex_m_mldsa.S"), options(raw));

#[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
extern "C" {
    fn pqcrystals_dilithium_ntt(p: *mut i32);
    fn pqcrystals_dilithium_invntt_tomont(p: *mut i32);
    fn pqcrystals_dilithium_asm_pointwise_montgomery(c: *mut i32, a: *const i32, b: *const i32);
    fn pqcrystals_dilithium_asm_pointwise_acc_montgomery(c: *mut i32, a: *const i32, b: *const i32);
    fn pqcrystals_dilithium_asm_reduce32(a: *mut i32);
    fn pqcrystals_dilithium_asm_caddq(a: *mut i32);
    fn pqcrystals_dilithium_poly_add(c: *mut i32, a: *const i32, b: *const i32);
    fn pqcrystals_dilithium_poly_sub(c: *mut i32, a: *const i32, b: *const i32);
}

/// An element of the polynomial quotient ring  = \mathbb{Z}_q[X] / (X^{256} + 1)$ for ML-DSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct Polynomial {
    pub coeffs: [i32; MLDSA_N],
}

impl Default for Polynomial {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Polynomial {
    /// The zero polynomial with all 256 coefficients equal to 0.
    pub const ZERO: Self = Self {
        coeffs: [0; MLDSA_N],
    };

    /// Create a polynomial from an array of 256 32-bit coefficients.
    pub const fn from_coeffs(coeffs: [i32; MLDSA_N]) -> Self {
        Self { coeffs }
    }

    /// Computes in-place forward Number-Theoretic Transform (NTT) in $.
    ///
    /// Transforms polynomial from standard coefficient order to NTT domain.
    pub fn ntt(&mut self) {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_ntt(self.coeffs.as_mut_ptr());
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        portable_ntt(&mut self.coeffs);
    }

    /// Computes in-place inverse Number-Theoretic Transform (InvNTT) in $
    /// and multiplies the result by ^{32} \pmod q$.
    ///
    /// The pair with [`Polynomial::ntt`] satisfies
    /// `invntt_tomont(pointwise_mont(a, b)) == a * b` for NTT-domain `a` and
    /// `b`, which is what [`Polynomial::mul_ring`] and ML-DSA rely on.
    pub fn invntt_tomont(&mut self) {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_invntt_tomont(self.coeffs.as_mut_ptr());
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        portable_invntt_tomont(&mut self.coeffs);
    }

    /// Pointwise multiplication of two polynomials in the NTT domain:
    /// computes [i] = a[i] \cdot b[i] \cdot 2^{-32} \pmod q$ for all 256 coefficients.
    pub fn pointwise_mont(&self, other: &Self) -> Self {
        let mut r = Self::ZERO;
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_asm_pointwise_montgomery(
                r.coeffs.as_mut_ptr(),
                self.coeffs.as_ptr(),
                other.coeffs.as_ptr(),
            );
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for i in 0..MLDSA_N {
                let prod = (self.coeffs[i] as i64) * (other.coeffs[i] as i64);
                r.coeffs[i] = montgomery_reduce(prod);
            }
        }
        r
    }

    /// Pointwise multiplication with accumulation in the NTT domain:
    /// computes [i] += a[i] \cdot b[i] \cdot 2^{-32} \pmod q$ for all 256 coefficients.
    pub fn pointwise_acc_mont(&self, other: &Self, acc: &mut Self) {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_asm_pointwise_acc_montgomery(
                acc.coeffs.as_mut_ptr(),
                self.coeffs.as_ptr(),
                other.coeffs.as_ptr(),
            );
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for i in 0..MLDSA_N {
                let prod = (self.coeffs[i] as i64) * (other.coeffs[i] as i64);
                let red = montgomery_reduce(prod);
                acc.coeffs[i] = acc.coeffs[i].wrapping_add(red);
            }
        }
    }

    /// Full ring multiplication (X) = a(X) \cdot b(X) \pmod{X^{256} + 1} \pmod{8380417}$.
    ///
    /// Accelerated by forward NTT, pointwise Montgomery multiplication, inverse NTT,
    /// and conditional addition modulo $.
    pub fn mul_ring(&self, other: &Self) -> Self {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        {
            let mut a_ntt = *self;
            let mut b_ntt = *other;
            a_ntt.ntt();
            b_ntt.ntt();
            let mut prod = a_ntt.pointwise_mont(&b_ntt);
            prod.invntt_tomont();
            prod.caddq();
            prod
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            let mut prod = [0i64; 2 * MLDSA_N];
            for i in 0..MLDSA_N {
                for j in 0..MLDSA_N {
                    prod[i + j] += (self.coeffs[i] as i64) * (other.coeffs[j] as i64);
                }
            }
            let mut out = Self::ZERO;
            for i in 0..MLDSA_N {
                let coeff = (prod[i] - prod[i + MLDSA_N]) % (MLDSA_Q as i64);
                let mut c = coeff as i32;
                if c < 0 {
                    c += MLDSA_Q;
                }
                out.coeffs[i] = c;
            }
            out
        }
    }

    /// In-place reduction of all coefficients modulo $.
    pub fn reduce32(&mut self) {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_asm_reduce32(self.coeffs.as_mut_ptr());
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for c in self.coeffs.iter_mut() {
                *c = reduce32_portable(*c);
            }
        }
    }

    /// In-place conditional addition of $ to negative coefficients,
    /// ensuring all coefficients are in -1$.
    pub fn caddq(&mut self) {
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_asm_caddq(self.coeffs.as_mut_ptr());
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for c in self.coeffs.iter_mut() {
                if *c < 0 {
                    *c += MLDSA_Q;
                }
            }
        }
    }

    /// Pointwise addition of two polynomials.
    pub fn add(&self, other: &Self) -> Self {
        let mut r = Self::ZERO;
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_poly_add(
                r.coeffs.as_mut_ptr(),
                self.coeffs.as_ptr(),
                other.coeffs.as_ptr(),
            );
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for i in 0..MLDSA_N {
                r.coeffs[i] = self.coeffs[i] + other.coeffs[i];
            }
        }
        r
    }

    /// Pointwise subtraction of two polynomials.
    pub fn sub(&self, other: &Self) -> Self {
        let mut r = Self::ZERO;
        #[cfg(all(nistp_asm_cm4, not(feature = "force-portable")))]
        unsafe {
            pqcrystals_dilithium_poly_sub(
                r.coeffs.as_mut_ptr(),
                self.coeffs.as_ptr(),
                other.coeffs.as_ptr(),
            );
        }

        #[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
        {
            for i in 0..MLDSA_N {
                r.coeffs[i] = self.coeffs[i] - other.coeffs[i];
            }
        }
        r
    }
}

/// Montgomery reduction for portable fallback:
/// computes  \pmod q$.
#[inline]
pub fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(MLDSA_QINV) as i64;
    let t = (a - t * (MLDSA_Q as i64)) >> 32;
    t as i32
}

/// Portable reduction modulo  = 8380417$.
#[inline]
pub fn reduce32_portable(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * MLDSA_Q
}

// ---------------------------------------------------------------------------
// Portable NTT backend
//
// The assembly backend (`asm/cortex_m_mldsa.S`) implements the reference
// NTT of pqcrystals/pqm4. Without `nistp_asm_cm4` the transform has to exist
// in software as well: ML-DSA samples the matrix `A` *directly in the NTT
// domain* (the NTT is a bijection, so uniform coefficients are a uniform
// NTT-domain polynomial and the reference implementations never transform
// it), and every product in the signing and verification loops goes through
// `ntt` / `pointwise_mont` / `invntt_tomont`. The two backends must agree
// exactly, which `test_ntt_chain_matches_schoolbook` checks on every target.
// ---------------------------------------------------------------------------

/// Twiddle factors `zetas[i]` of the reference NTT, in Montgomery form
/// (`ζ^i · 2^32 mod q` in bit-reversed order; entry 0 is unused).
///
/// Same table as `zetas_new332` in the assembly file and as FIPS 204
/// Appendix B; only the portable backend reads it.
#[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
const ZETAS: [i32; MLDSA_N] = [
    0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251,
    -2091905, 3119733, -2884855, 3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488,
    -1119584, 2619752, -2108549, -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497,
    280005, 2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439, -3861115,
    -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
    -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043, 3900724,
    -2556880, 2071892, -2797779, -3930395, -1528703, -3677745, -3041255, -1452451, 3475950,
    2176455, -1585221, -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
    3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047, -671102, -1228525,
    -22981, -1308169, -381987, 1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992,
    44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969,
    -1316856, 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669,
    -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961, 2091667, 3407706, 2316500,
    3817976, -3342478, 2244091, -2446433, -3562462, 266997, 2434439, -1235728, 3513181, -3520352,
    -3759364, -1197226, -3193378, 900702, 1859098, 909542, 819034, 495491, -1613174, -43260,
    -522500, -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838, 342297,
    286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044, 2842341, 2691481, -2590150,
    1265009, 4055324, 1247620, 2486353, 1595974, -3767016, 1250494, 2635921, -3548272, -2994039,
    1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115,
    -1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412,
    -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455,
    -164721, 1957272, 3369112, 185531, -1207385, -3183426, 162844, 1616392, 3014001, 810149,
    1652634, -3694233, -1799107, -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735,
    472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893, -2939036,
    -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306,
    -1362209, 3937738, 1400424, -846154, 1976782,
];

/// Portable forward NTT: the reference butterfly network with Montgomery
/// twiddles, so each `montgomery_reduce(zeta · x)` yields `ζ · x` and the
/// output is a clean NTT — byte-identical to the assembly backend.
#[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
fn portable_ntt(a: &mut [i32]) {
    let mut k = 0usize;
    let mut len = MLDSA_N / 2;
    while len > 0 {
        let mut start = 0usize;
        while start < MLDSA_N {
            k += 1;
            let zeta = ZETAS[k] as i64;
            let mut j = start;
            while j < start + len {
                let t = montgomery_reduce(zeta * a[j + len] as i64);
                a[j + len] = a[j] - t;
                a[j] += t;
                j += 1;
            }
            start = j + len;
        }
        len >>= 1;
    }
}

/// Portable inverse NTT multiplied by `2^32 mod q`, the exact counterpart of
/// [`portable_ntt`]. The final `41978 = mont²/256 mod q` folds the `1/256`
/// of the inverse transform and the Montgomery factor into one reduction,
/// as `invntt_tomont` does in the reference C code.
#[cfg(any(not(nistp_asm_cm4), feature = "force-portable"))]
fn portable_invntt_tomont(a: &mut [i32]) {
    const F: i64 = 41978;
    let mut k = MLDSA_N;
    let mut len = 1usize;
    while len < MLDSA_N {
        let mut start = 0usize;
        while start < MLDSA_N {
            k -= 1;
            let zeta = -(ZETAS[k] as i64);
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce(zeta * a[j + len] as i64);
                j += 1;
            }
            start = j + len;
        }
        len <<= 1;
    }
    for c in a.iter_mut() {
        *c = montgomery_reduce(F * (*c) as i64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schoolbook_mul(a: &[i32; MLDSA_N], b: &[i32; MLDSA_N]) -> [i32; MLDSA_N] {
        let mut prod = [0i64; 2 * MLDSA_N];
        for i in 0..MLDSA_N {
            for j in 0..MLDSA_N {
                prod[i + j] += (a[i] as i64) * (b[j] as i64);
            }
        }
        let mut out = [0i32; MLDSA_N];
        for i in 0..MLDSA_N {
            let coeff = (prod[i] - prod[i + MLDSA_N]) % (MLDSA_Q as i64);
            let mut c = coeff as i32;
            if c < 0 {
                c += MLDSA_Q;
            }
            out[i] = c;
        }
        out
    }

    #[test]
    fn test_ntt_chain_matches_schoolbook() {
        // The `ntt` / `pointwise_mont` / `invntt_tomont` chain must be a
        // faithful ring multiplication on both backends: ML-DSA relies on it
        // for every product, and only the assembly backend has a fast NTT.
        let mut a = Polynomial::ZERO;
        let mut b = Polynomial::ZERO;
        for i in 0..MLDSA_N {
            a.coeffs[i] = ((i * 1013 + 7) % (MLDSA_Q as usize)) as i32;
            b.coeffs[i] = ((i * 2029 + 11) % (MLDSA_Q as usize)) as i32;
        }
        let mut a_hat = a;
        let mut b_hat = b;
        a_hat.ntt();
        b_hat.ntt();
        let mut prod = a_hat.pointwise_mont(&b_hat);
        prod.invntt_tomont();
        prod.caddq();
        let expected = schoolbook_mul(&a.coeffs, &b.coeffs);
        for i in 0..MLDSA_N {
            let g = (prod.coeffs[i] % MLDSA_Q + MLDSA_Q) % MLDSA_Q;
            assert_eq!(
                g, expected[i],
                "NTT chain mismatch at index {}: {} vs {}",
                i, g, expected[i]
            );
        }
    }

    #[test]
    fn test_zero_poly() {
        let mut p = Polynomial::ZERO;
        p.ntt();
        assert_eq!(p.coeffs, [0; MLDSA_N]);
        p.invntt_tomont();
        assert_eq!(p.coeffs, [0; MLDSA_N]);
    }

    #[test]
    fn test_add_sub() {
        let mut a = Polynomial::ZERO;
        let mut b = Polynomial::ZERO;
        for i in 0..MLDSA_N {
            a.coeffs[i] = (i * 100) as i32;
            b.coeffs[i] = (i * 50 + 7) as i32;
        }
        let sum = a.add(&b);
        let diff = a.sub(&b);
        for i in 0..MLDSA_N {
            assert_eq!(sum.coeffs[i], a.coeffs[i] + b.coeffs[i]);
            assert_eq!(diff.coeffs[i], a.coeffs[i] - b.coeffs[i]);
        }
    }

    #[test]
    fn test_mul_ring_matches_schoolbook() {
        let mut a = Polynomial::ZERO;
        let mut b = Polynomial::ZERO;
        for i in 0..MLDSA_N {
            a.coeffs[i] = ((i * 1013 + 7) % (MLDSA_Q as usize)) as i32;
            b.coeffs[i] = ((i * 2029 + 11) % (MLDSA_Q as usize)) as i32;
        }
        let expected = schoolbook_mul(&a.coeffs, &b.coeffs);
        let prod = a.mul_ring(&b);
        for i in 0..MLDSA_N {
            let got = (prod.coeffs[i] % MLDSA_Q + MLDSA_Q) % MLDSA_Q;
            assert_eq!(
                got, expected[i],
                "ML-DSA ring multiplication mismatch at index {}",
                i
            );
        }
    }
}
