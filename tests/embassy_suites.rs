//! embassy-crypto-test Wycheproof/generated suites against the MCU driver.
//!
//! Dual-mode test target (cargo-qemu-test's dual-demo pattern):
//! - host: `cargo test --features embassy-all --test embassy_suites` runs a
//!   libtest-mimic `main`, keeping libtest-style output;
//! - bare metal: `cargo qtest --target thumbv7em-none-eabihf --features
//!   embassy-all --test embassy_suites` compiles the same cases as an
//!   `embedded_test::tests` module and runs each one in a fresh QEMU boot
//!   (MPS2-AN386 / Cortex-M4).
//!
//! Test-only: the RNG lives in embassy-crypto-test and is never shipped in the
//! driver.

#![cfg_attr(target_os = "none", no_std, no_main)]
#![allow(unexpected_cfgs)]

#[allow(unused_imports)]
use mcu_crypto_asm as _;
// Forces the stub drivers (md5, sha1, sha224, sha256, hmac-sha1/224/256 —
// operations this crate does not implement) to be linked so hosts that cannot
// dead-strip dead references (MSVC) resolve embassy-crypto-test's symbols.
use embassy_crypto_stub as _;

// Bare-metal runtime force-links (cortex-m/cortex-m-rt/xtensa-lx-rt) and the
// riscv32 `_start` stub are emitted by the `#[qemu_test::tests]` expansion
// itself (qemu-test >= 0.2.0).

macro_rules! suites {
    ($($(#[$m:meta])* $name:ident),* $(,)?) => {
        #[qemu_test::tests]
        mod embedded {
            // Both the print import and #[init] exist only for the test bodies
            // below, which are all gated on embassy-all; without it the module
            // compiles to zero tests and both would be unused.
            #[cfg(all(target_os = "none", feature = "embassy-all"))]
            use semihosting::println;

            #[cfg(feature = "embassy-all")]
            #[init]
            fn init() {}

            $(#[test]
            $(#[$m])*
            #[cfg(feature = "embassy-all")]
            fn $name() {
                println!("hello world");

                let outcome = embassy_crypto_test::$name();
                if let Err(e) = &outcome {
                    println!("test failed: {:?}", e);
                }

                assert!(outcome.unwrap().passed > 0);
            })*
        }
    };
}

suites! {
    sha384, sha512, sha512_224, sha512_256,
    hmac_sha384, hmac_sha512, hmac_sha512_224, hmac_sha512_256,
    // The SHA-3/HMAC-SHA3/SHAKE generated vectors add ~70 KB of .rodata,
    // which overflows the 768 KB RODATA region of cargo-qemu-test's default
    // ESP32-S3 memory map. These suites exercise only portable Rust (already
    // covered by every non-xtensa target), so drop them from the xtensa link
    // until the map is rebalanced upstream (xoviat/cargo-qemu-test#12).
    // NOTE: the suites! macro binds attributes to a single following name,
    // so every name carries its own cfg.
    #[cfg(not(target_arch = "xtensa"))]
    sha3_224,
    #[cfg(not(target_arch = "xtensa"))]
    sha3_256,
    #[cfg(not(target_arch = "xtensa"))]
    sha3_384,
    #[cfg(not(target_arch = "xtensa"))]
    sha3_512,
    #[cfg(not(target_arch = "xtensa"))]
    hmac_sha3_224,
    #[cfg(not(target_arch = "xtensa"))]
    hmac_sha3_256,
    #[cfg(not(target_arch = "xtensa"))]
    hmac_sha3_384,
    #[cfg(not(target_arch = "xtensa"))]
    hmac_sha3_512,
    #[cfg(not(target_arch = "xtensa"))]
    shake128,
    #[cfg(not(target_arch = "xtensa"))]
    shake256,
    aes128_ecb, aes256_ecb, aes128_cbc, aes256_cbc, aes128_ctr, aes256_ctr,
    aes128_gcm, aes256_gcm, aes128_ccm, aes256_ccm,
    aes128_cmac, aes256_cmac,
    chacha8, chacha12, chacha20,
    chacha8_poly1305, chacha12_poly1305, chacha20_poly1305,
    p256_arith, p256_ecdh, p256_ecdsa, p384_arith, p384_ecdh, p384_ecdsa,
    x25519_dh, x25519_keygen, ed25519_verify, ed25519_sign,
    // The ML-KEM-768 Wycheproof vectors add ~1.25 MB of .rodata, which fits
    // neither cargo-qemu-test's 896 KB ESP32-S3 RODATA region nor its 2 MB
    // Cortex-M33 FLASH region. The portable and assembly paths stay covered
    // on host/M3/M4/riscv.
    // NOTE: the suites! macro binds attributes to a single following name,
    // so every name carries its own cfg.
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mlkem_768_keygen,
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mlkem_768_encaps,
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mlkem_768_decaps,
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mlkem_768_decaps_expanded,
    // The ML-DSA-65 Wycheproof vectors add ~2.5 MB of .rodata on top of the
    // ML-KEM ones, so they carry the same exclusions as those suites.
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mldsa_65_sign_seed,
    #[cfg(not(any(target_arch = "xtensa", small_flash)))]
    mldsa_65_verify,
    poly1305, chacha20_djb, openssh_chacha20_poly1305,
}
