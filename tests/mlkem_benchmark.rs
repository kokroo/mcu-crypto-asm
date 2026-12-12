//! Head-to-head ML-KEM-768 benchmark: this repository's handwritten RV32
//! assembly backend (`mcu_crypto_asm::mlkem768`) against RustCrypto's
//! pure-Rust `ml-kem` 0.3.7, both built for `riscv32imac-unknown-none-elf`
//! in release mode and run under QEMU's `virt` machine.
//!
//! Run it with:
//!
//! ```sh
//! cargo qtest --target riscv32imac-unknown-none-elf --release \
//!   --test mlkem_benchmark --qemu-arg=-icount --qemu-arg=shift=0,sleep=off \
//!   --show-output -- mlkem768
//! ```
//!
//! `cargo test --test mlkem_benchmark` also runs it on the host, where the
//! counter falls back to wall-clock nanoseconds (different unit, noisy — for
//! sanity checks only).
//!
//! # What is compared
//!
//! Both implementations are driven through their *derandomized* FIPS 203
//! entry points with byte-identical inputs, so the compared workloads are the
//! same operation rather than merely similar ones:
//!
//! | operation | this crate                        | `ml-kem` 0.3.7                                  |
//! |-----------|-----------------------------------|--------------------------------------------------|
//! | keygen    | `mlkem768::keygen(d, z)`          | `DecapsulationKey::from_seed(d‖z)`               |
//! | encaps    | `mlkem768::encapsulate(ek, m)`    | `EncapsulationKey::encapsulate_deterministic(m)` |
//! | decaps    | `mlkem768::decapsulate(dk, ct)`   | `DecapsulationKey::decapsulate(ct)`              |
//!
//! `ml-kem` needs no RNG for any of these, so no host entropy is involved.
//! [`parity`] asserts that both produce byte-identical ciphertexts and shared
//! secrets before any number is reported.
//!
//! Known asymmetry, small and *against* this crate: our `encapsulate` and
//! `decapsulate` re-run the FIPS 203 §7.2 modulus check of `ek` on every
//! call, whereas `ml-kem` validates a key only when it is imported from bytes
//! and skips that check for keys built from a seed.
//!
//! # What the numbers are
//!
//! Guest **retired instructions**, read with `rdinstret` (CSR `0xC02`) around
//! each operation under `qemu-system-riscv32 -icount shift=0,sleep=off`.
//! They are *not* silicon cycles: QEMU models no caches, pipelines or memory
//! wait states, and a 16-bit compressed instruction counts as one instruction
//! here. Under icount the count is deterministic, so the ratio between two
//! implementations measured in the same run is exact and reproducible;
//! absolute cycle counts would need the same harness on hardware with a cycle
//! counter.
//!
//! # Why the measurement window is pinned the way it is
//!
//! The crypto calls are side-effect-free as far as LLVM is concerned (they
//! only touch their own locals), so a bare `counter(); op(); counter();`
//! window is not trustworthy: with LTO the optimiser deletes the call when
//! its result is unused, or hoists it out of the window entirely —
//! `core::hint::black_box` alone does not prevent that. Every window here is
//! therefore pinned at both ends:
//!
//! * the start reading flows into the workload as an *salt* (an opaque `asm!`
//!   output the optimiser cannot fold), so the workload cannot be hoisted
//!   above the window start;
//! * the workload's result is written to [`SINK`] with a volatile store
//!   before the end reading, and that store may not cross either `counter()`
//!   `asm!` (which is a full memory clobber), so it cannot be sunk past the
//!   window end.
//!
//! [`validate_instrument`] re-checks both properties at runtime: the window
//! must scale linearly with 4x the work or the test fails.

#![cfg_attr(target_os = "none", no_std, no_main)]
#![allow(unexpected_cfgs)]

#[allow(unused_imports)]
use mcu_crypto_asm as _;

#[qemu_test::tests]
mod embedded {
    #[init]
    fn init() {}

    #[cfg(any(target_arch = "riscv32", not(target_os = "none")))]
    mod bench {
        #[cfg(all(target_os = "none", target_arch = "riscv32"))]
        use semihosting::{print, println};

        use mcu_crypto_asm::mlkem768;
        use ml_kem::{Decapsulate, DecapsulationKey, KeyExport, MlKem768, Seed, B32};

        // ------------------------------------------------------------------
        // Deterministic inputs, identical for both implementations
        // ------------------------------------------------------------------

        /// ML-KEM-768 key-generation seed `d`.
        const D: [u8; 32] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x1F, 0x2E, 0x3D, 0x4C, 0x5B, 0x6A, 0x79, 0x88, 0x97, 0xA6, 0xB5, 0xC4,
            0xD3, 0xE2, 0xF1, 0x00,
        ];
        /// ML-KEM-768 implicit-rejection seed `z`.
        const Z: [u8; 32] = [
            0xA5, 0x5A, 0xA5, 0x5A, 0xC3, 0x3C, 0xC3, 0x3C, 0x0F, 0xF0, 0x0F, 0xF0, 0x12, 0x34,
            0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0x11, 0x22, 0x33, 0x44,
        ];
        /// `Z` with its first byte flipped: a second valid decapsulation key
        /// that differs only in `z`, used to salt the decapsulation window
        /// (selecting between the two keys must not change the work done).
        const Z_ALT: [u8; 32] = {
            let mut z = Z;
            z[0] ^= 0xFF;
            z
        };
        /// Encapsulation randomness `m`.
        const M: [u8; 32] = [
            0x7E, 0x41, 0x92, 0x6D, 0x0A, 0xF7, 0x35, 0x8C, 0xB1, 0x26, 0xD9, 0x4E, 0x5F, 0x80,
            0xA3, 0x6C, 0x19, 0xE7, 0x04, 0xBB, 0x52, 0xCA, 0x6F, 0x1D, 0x98, 0x27, 0xE0, 0x43,
            0x8A, 0xD5, 0x6B, 0xF2,
        ];

        /// Unmeasured warm-up windows and measured windows per operation.
        const WARMUP: usize = 2;
        const ITERS: usize = 8;

        // ------------------------------------------------------------------
        // Counter and measurement window
        // ------------------------------------------------------------------

        /// Guest retired-instruction counter: `csrrs rd, instret, x0` (Zicntr
        /// CSR 0xC02, low 32 bits). Under `-icount shift=0` QEMU counts
        /// deterministic retired guest instructions, so window deltas are
        /// exact and reproducible. The register wraps every 2^32
        /// instructions — far longer than any window here — so
        /// `wrapping_sub` is exact.
        #[cfg(all(target_os = "none", target_arch = "riscv32"))]
        #[inline(always)]
        fn counter() -> u32 {
            let v: u32;
            // SAFETY: `csrrs rd, 0xC02, x0` only reads a read-only counter
            // CSR, which QEMU's rv32 `virt` implements. The operand is
            // deliberately *not* `nomem`: the implicit memory clobber is what
            // stops memory accesses from being moved across the window edge.
            unsafe {
                core::arch::asm!("csrrs {0}, 0xC02, zero", out(reg) v, options(nostack));
            }
            v
        }

        /// Host fallback for `cargo test`: wall-clock nanoseconds.
        #[cfg(not(target_os = "none"))]
        #[inline(always)]
        fn counter() -> u32 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u32)
                .unwrap_or(0)
        }

        #[cfg(all(target_os = "none", target_arch = "riscv32"))]
        const COUNTER_NAME: &str = "rdinstret (guest retired instructions, QEMU -icount shift=0)";
        #[cfg(not(target_os = "none"))]
        const COUNTER_NAME: &str = "SystemTime wall clock (host run, ns)";

        #[cfg(all(target_os = "none", target_arch = "riscv32"))]
        const UNIT: &str = "instructions";
        #[cfg(not(target_os = "none"))]
        const UNIT: &str = "ns";

        /// Result sink for the window's end pin; read back once at the end of
        /// the run so the stored values are observably live.
        static mut SINK: u64 = 0;

        fn escape(v: u64) {
            // SAFETY: measurement windows never overlap, so there is a single
            // writer at a time.
            unsafe { core::ptr::write_volatile(&raw mut SINK, v) }
        }

        /// Runs `work` between two counter readings and returns
        /// `(delta, result)`.
        ///
        /// `work` receives the start reading: every implementation below
        /// mixes it into one input byte (an opaque `asm!` output), which pins
        /// the workload after the window start. Its result goes through
        /// [`escape`] before the end reading, which pins it before the window
        /// end. See the module docs for why both pins are required.
        fn measure<F: FnMut(u32) -> u64>(work: &mut F) -> (u32, u64) {
            let start = counter();
            let value = work(start);
            escape(value);
            let end = counter();
            (end.wrapping_sub(start), value)
        }

        /// Deliberately trivial window, used to report the instrumentation
        /// overhead itself.
        #[inline(never)]
        fn spin(iters: u32, salt: u32) -> u64 {
            let mut x = salt as u64;
            let mut i = 0u32;
            while i < iters {
                x = x.wrapping_add((i ^ salt) as u64);
                i = i.wrapping_add(1);
            }
            x
        }

        /// Cheap digest of a result. Its only job is to make the workload's
        /// output observable so the optimiser cannot drop or move the
        /// workload; it is applied to the same-size buffer for both
        /// implementations, so it cancels out of the comparison.
        fn checksum(v: &[u8]) -> u64 {
            let mut h: u64 = 0;
            let mut i = 0;
            while i + 8 <= v.len() {
                let mut w = [0u8; 8];
                w.copy_from_slice(&v[i..i + 8]);
                h = h.rotate_left(7) ^ u64::from_le_bytes(w);
                i += 8;
            }
            if i < v.len() {
                let mut w = [0u8; 8];
                w[..v.len() - i].copy_from_slice(&v[i..]);
                h ^= u64::from_le_bytes(w);
            }
            h
        }

        // ------------------------------------------------------------------
        // Statistics
        // ------------------------------------------------------------------

        struct Stats {
            raw: [u32; ITERS],
            total: u64,
            min: u32,
            max: u32,
        }

        fn bench_op<F: FnMut(u32) -> u64>(mut work: F) -> Stats {
            for _ in 0..WARMUP {
                let _ = measure(&mut work);
            }
            let mut stats = Stats {
                raw: [0; ITERS],
                total: 0,
                min: u32::MAX,
                max: 0,
            };
            for slot in stats.raw.iter_mut() {
                let (d, _) = measure(&mut work);
                *slot = d;
                stats.total += d as u64;
                stats.min = stats.min.min(d);
                stats.max = stats.max.max(d);
            }
            stats
        }

        fn mean(s: &Stats) -> u64 {
            s.total / ITERS as u64
        }

        fn print_line(label: &str, s: &Stats) {
            print!(
                "  {:<16} mean {:>10}  (min {} max {})  raw:",
                label,
                mean(s),
                s.min,
                s.max
            );
            for d in s.raw.iter() {
                print!(" {}", d);
            }
            println!();
        }

        /// Signed improvement of `ours` over `theirs`, in per-mille
        /// (positive = ours used fewer instructions).
        fn improvement_per_mille(ours: &Stats, theirs: &Stats) -> i64 {
            let o = ours.total as i64;
            let t = theirs.total as i64;
            (t - o) * 1000 / t
        }

        fn print_ratio(ours: &Stats, theirs: &Stats) {
            let ratio = ours.total * 1000 / theirs.total;
            let imp = improvement_per_mille(ours, theirs);
            if imp >= 0 {
                println!(
                    "  mcu-crypto-asm = {}.{:03}x ml-kem 0.3.7  ({}.{:01}% fewer {})",
                    ratio / 1000,
                    ratio % 1000,
                    imp / 10,
                    imp % 10,
                    UNIT
                );
            } else {
                println!(
                    "  mcu-crypto-asm = {}.{:03}x ml-kem 0.3.7  ({}.{:01}% more {})",
                    ratio / 1000,
                    ratio % 1000,
                    -imp / 10,
                    -imp % 10,
                    UNIT
                );
            }
        }

        // ------------------------------------------------------------------
        // Instrument validation
        // ------------------------------------------------------------------

        /// Linearity tolerance for the instrument check, in per-mille of the
        /// expected 4.000 ratio. Under QEMU's icount the retired-instruction
        /// count is deterministic and the ratio comes out exact, so the guest
        /// keeps a tight band. A host wall-clock run is noisy (frequency
        /// scaling, scheduler, shared CI runners), so it gets a wider one:
        /// the property under test is a window that measures ~4.000 for 4x
        /// the work versus a badly pinned one that measures ~1.000 for both,
        /// and even 600 per mille separates those two cleanly.
        #[cfg(all(target_os = "none", target_arch = "riscv32"))]
        const RATIO_TOL_PER_MILLE: u64 = 50;
        #[cfg(not(target_os = "none"))]
        const RATIO_TOL_PER_MILLE: u64 = 400;

        /// Attempts made by [`validate_instrument`]; the smallest reading of
        /// each window size wins. See there for why.
        const VALIDATE_ATTEMPTS: usize = 5;

        /// The counter is only trustworthy if the window scales linearly with
        /// the work done, and only if the overhead of a window itself is
        /// negligible next to an ML-KEM operation.
        fn validate_instrument() {
            // Warm the code path and the host CPU frequency first: measuring
            // a cold 1M window against a warm 4M one skews the ratio on a
            // wall-clock counter (QEMU icount is unaffected either way). Both
            // sizes are warmed, because a runner's frequency ramp outlasts a
            // single 1M warm-up window.
            let _ = measure(&mut |salt| spin(4_000_000, salt));
            let _ = measure(&mut |salt| spin(1_000_000, salt));
            // Keep the smallest reading of each size over several attempts:
            // a preemption or a frequency step only ever inflates a window,
            // so the minimum is the sample least contaminated by the machine
            // around it. Under `-icount` every attempt returns the same
            // number, so the guest path is unaffected.
            let mut d1 = u32::MAX;
            let mut d4 = u32::MAX;
            for _ in 0..VALIDATE_ATTEMPTS {
                let (a, _) = measure(&mut |salt| spin(1_000_000, salt));
                let (b, _) = measure(&mut |salt| spin(4_000_000, salt));
                d1 = d1.min(a);
                d4 = d4.min(b);
            }
            let (overhead, _) = measure(&mut |salt| salt as u64);
            let ratio = d4 as u64 * 1000 / d1 as u64;
            println!(
                "instrument: {}  spin(1M) = {}, spin(4M) = {} (ratio {}.{:03}, want 4.000), window overhead = {} {}",
                COUNTER_NAME,
                d1,
                d4,
                ratio / 1000,
                ratio % 1000,
                overhead,
                UNIT
            );
            assert!(d1 > 0, "counter did not advance inside the window");
            assert!(
                ratio > 4000 - RATIO_TOL_PER_MILLE && ratio < 4000 + RATIO_TOL_PER_MILLE,
                "counter is not proportional to work: 1M -> {d1}, 4M -> {d4}"
            );
        }

        // ------------------------------------------------------------------
        // Helpers
        // ------------------------------------------------------------------

        fn seed64(d: &[u8; 32], z: &[u8; 32]) -> [u8; 64] {
            let mut s = [0u8; 64];
            s[..32].copy_from_slice(d);
            s[32..].copy_from_slice(z);
            s
        }

        /// The 1184-byte encapsulation key embedded in this crate's
        /// `dk = NTT(s) ‖ ek ‖ H(ek) ‖ z` layout.
        fn our_ek(dk: &[u8; mlkem768::SECRETKEYBYTES]) -> [u8; mlkem768::PUBLICKEYBYTES] {
            let off = mlkem768::KYBER_POLYVECBYTES;
            dk[off..off + mlkem768::PUBLICKEYBYTES]
                .try_into()
                .expect("ek slice length")
        }

        /// The 1184 bytes both implementations are asked to digest when
        /// pinning a key-generation result.
        fn our_ek_copy(dk: &[u8; mlkem768::SECRETKEYBYTES]) -> [u8; mlkem768::PUBLICKEYBYTES] {
            let mut ek = [0u8; mlkem768::PUBLICKEYBYTES];
            ek.copy_from_slice(&our_ek(dk));
            ek
        }

        // ------------------------------------------------------------------
        // Parity: the two implementations must agree byte for byte
        // ------------------------------------------------------------------

        pub fn parity() {
            let dk_o = mlkem768::keygen(&D, &Z);
            let ek_o = our_ek(&dk_o);
            let (ct_o, ss_o) = mlkem768::encapsulate(&ek_o, &M).expect("our encapsulate");

            let dk_r = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed64(&D, &Z)));
            let (ct_r, ss_r) = dk_r
                .encapsulation_key()
                .encapsulate_deterministic(&B32::from(M));

            assert_eq!(
                &ct_o[..],
                ct_r.as_slice(),
                "encapsulated ciphertext differs"
            );
            assert_eq!(
                &ss_o[..],
                ss_r.as_slice(),
                "encapsulated shared secret differs"
            );

            let ss_o2 = mlkem768::decapsulate(&dk_o, &ct_o).expect("our decapsulate");
            let ss_r2 = dk_r.decapsulate(&ct_r);
            assert_eq!(&ss_o2[..], ss_r2.as_slice(), "decapsulated secret differs");
            assert_eq!(
                &ss_o2[..],
                &ss_o[..],
                "decaps did not recover the encapsulated secret"
            );

            println!("parity: ciphertext and shared secret byte-identical in both directions OK");
        }

        // ------------------------------------------------------------------
        // Benchmark
        // ------------------------------------------------------------------

        pub fn run() {
            println!("ML-KEM-768: mcu-crypto-asm (RV32 asm) vs RustCrypto ml-kem 0.3.7");
            println!("counter: {} ({})", COUNTER_NAME, UNIT);
            println!(
                "warmup {} windows, {} measured windows per operation",
                WARMUP, ITERS
            );
            println!();

            validate_instrument();
            parity();
            println!();

            // --- setup, untimed: identical keys and ciphertext for both ---
            let dk_o_a = mlkem768::keygen(&D, &Z);
            let dk_o_b = mlkem768::keygen(&D, &Z_ALT);
            let ek_o = our_ek(&dk_o_a);
            let (ct_o, _) = mlkem768::encapsulate(&ek_o, &M).expect("our encapsulate");

            let dk_r_a = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed64(&D, &Z)));
            let dk_r_b = DecapsulationKey::<MlKem768>::from_seed(Seed::from(seed64(&D, &Z_ALT)));
            let (ct_r, _) = dk_r_a
                .encapsulation_key()
                .encapsulate_deterministic(&B32::from(M));
            assert_eq!(&ct_o[..], ct_r.as_slice(), "setup ciphertext differs");

            // --- keygen ---
            let ours_kg = bench_op(|salt| {
                let mut z = Z;
                z[0] ^= salt as u8;
                let dk = mlkem768::keygen(&D, &z);
                checksum(&our_ek_copy(&dk))
            });
            let theirs_kg = bench_op(|salt| {
                let mut sd = seed64(&D, &Z);
                sd[32] ^= salt as u8;
                let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(sd));
                checksum(dk.encapsulation_key().to_bytes().as_slice())
            });

            // --- encaps ---
            let ours_en = bench_op(|salt| {
                let mut m = M;
                m[0] ^= salt as u8;
                let (ct, ss) = mlkem768::encapsulate(&ek_o, &m).expect("our encapsulate");
                checksum(&ct) ^ checksum(&ss)
            });
            let theirs_en = bench_op(|salt| {
                let mut m = M;
                m[0] ^= salt as u8;
                let (ct, ss) = dk_r_a
                    .encapsulation_key()
                    .encapsulate_deterministic(&B32::from(m));
                checksum(ct.as_slice()) ^ checksum(ss.as_slice())
            });

            // --- decaps: salt by selecting between two keys that differ only
            // in `z`, so both keep taking the successful-decryption path ---
            let ours_de = bench_op(|salt| {
                let dk = if salt & 1 == 0 { &dk_o_a } else { &dk_o_b };
                let ss = mlkem768::decapsulate(dk, &ct_o).expect("our decapsulate");
                checksum(&ss)
            });
            let theirs_de = bench_op(|salt| {
                let dk = if salt & 1 == 0 { &dk_r_a } else { &dk_r_b };
                let ss = dk.decapsulate(&ct_r);
                checksum(ss.as_slice())
            });

            // --- report ---
            for (name, ours, theirs) in [
                ("keygen", &ours_kg, &theirs_kg),
                ("encaps", &ours_en, &theirs_en),
                ("decaps", &ours_de, &theirs_de),
            ] {
                println!("{} ({}):", name, UNIT);
                print_line("mcu-crypto-asm", ours);
                print_line("ml-kem 0.3.7", theirs);
                print_ratio(ours, theirs);
                println!();
            }

            println!("summary (mean {} per operation):", UNIT);
            println!(
                "  {:<8} {:>14} {:>14} {:>13} {:>11}",
                "op", "mcu-crypto-asm", "ml-kem 0.3.7", "ours/theirs", "improvement"
            );
            for (name, ours, theirs) in [
                ("keygen", &ours_kg, &theirs_kg),
                ("encaps", &ours_en, &theirs_en),
                ("decaps", &ours_de, &theirs_de),
            ] {
                let ratio = ours.total * 1000 / theirs.total;
                let imp = improvement_per_mille(ours, theirs);
                let (sign, imp) = if imp >= 0 { ("+", imp) } else { ("-", -imp) };
                println!(
                    "  {:<8} {:>14} {:>14} {}.{:03}x     {}{}.{:01}%",
                    name,
                    mean(ours),
                    mean(theirs),
                    ratio / 1000,
                    ratio % 1000,
                    sign,
                    imp / 10,
                    imp % 10
                );
            }

            // Keep the last stored sink value observable.
            let sink = unsafe { core::ptr::read_volatile(&raw const SINK) };
            println!();
            println!("sink = {}", sink);
        }
    }

    #[test]
    #[cfg(any(target_arch = "riscv32", not(target_os = "none")))]
    fn mlkem768_parity() {
        bench::parity();
    }

    #[test]
    #[cfg(any(target_arch = "riscv32", not(target_os = "none")))]
    fn mlkem768_bench() {
        bench::run();
    }
}
