//! ChaCha-Poly1305 authenticated encryption (RFC 8439 Section 2.8), with 8,
//! 12 or 20 ChaCha rounds.
//!
//! ChaCha20-Poly1305 is the RFC 8439 AEAD; ChaCha8-Poly1305 and
//! ChaCha12-Poly1305 are the same construction with the reduced-round cipher.
//! Encryption and decryption reuse the assembly-accelerated ChaCha and
//! Poly1305 kernels from [`crate::chacha20`] and [`crate::poly1305`].

use crate::chacha20::{chacha_block, chacha_state, ChaCha};
use crate::poly1305::Poly1305;

/// Returned when a ChaCha-Poly1305 tag does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTag;

/// A ChaCha-Poly1305 AEAD with a fixed round count, keyed once.
///
/// The layout is compact (33 bytes) so the value fits the 64-byte opaque
/// context `embassy-crypto` reserves for an AEAD driver context on 32-bit
/// targets; the nonce is supplied per operation.
#[derive(Clone)]
pub struct ChaChaPoly1305 {
    key: [u8; 32],
    rounds: u8,
}

/// Constant-time 128-bit tag comparison.
fn tag_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Zero-pad `len` bytes to the next multiple of 16 (RFC 8439 Section 2.8).
fn pad16(poly: &mut Poly1305, len: usize) {
    let rem = len % 16;
    if rem != 0 {
        static ZEROS: [u8; 16] = [0u8; 16];
        poly.update(&ZEROS[..16 - rem]);
    }
}

impl ChaChaPoly1305 {
    /// ChaCha20-Poly1305 (RFC 8439) with a 256-bit key.
    pub fn new(key: &[u8; 32]) -> Self {
        Self::with_rounds(key, 20)
    }

    /// ChaCha-Poly1305 with `rounds` ChaCha rounds (8, 12 or 20).
    pub fn with_rounds(key: &[u8; 32], rounds: u8) -> Self {
        assert!(
            matches!(rounds, 8 | 12 | 20),
            "unsupported ChaCha round count"
        );
        ChaChaPoly1305 { key: *key, rounds }
    }

    /// The number of ChaCha rounds this AEAD applies (8, 12 or 20).
    pub fn rounds(&self) -> u8 {
        self.rounds
    }

    /// The one-time Poly1305 key: the first 32 bytes of ChaCha block 0.
    fn poly_key(&self, nonce: &[u8; 12]) -> [u8; 32] {
        let state = chacha_state(&self.key, nonce, 0);
        let mut block = [0u8; 64];
        chacha_block(&mut block, &state, self.rounds);
        let mut key = [0u8; 32];
        key.copy_from_slice(&block[..32]);
        key
    }

    /// Poly1305 over `aad || pad16 || ciphertext || pad16 || le64(aad len) ||
    /// le64(ciphertext len)`.
    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut poly = Poly1305::new(&self.poly_key(nonce));

        poly.update(aad);
        pad16(&mut poly, aad.len());
        poly.update(ciphertext);
        pad16(&mut poly, ciphertext.len());

        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
        poly.update(&lens);

        poly.finish()
    }

    fn keystream(&self, nonce: &[u8; 12]) -> ChaCha {
        ChaCha::with_rounds(&self.key, nonce, 1, self.rounds)
    }

    /// Encrypt `buf` in place, authenticating it and `aad`, and return the tag.
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
        self.keystream(nonce).apply_keystream(buf);
        self.tag(nonce, aad, buf)
    }

    /// Verify `tag` over the ciphertext in `buf` and `aad`, then decrypt `buf`
    /// in place.
    ///
    /// On [`InvalidTag`] the contents of `buf` are left untouched.
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), InvalidTag> {
        // The MAC covers the ciphertext, so authenticate before decrypting.
        let expected = self.tag(nonce, aad, buf);
        if !tag_eq(&expected, tag) {
            return Err(InvalidTag);
        }
        self.keystream(nonce).apply_keystream(buf);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        fn digit(b: u8) -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("bad hex digit"),
            }
        }
        let b = s.as_bytes();
        assert_eq!(b.len(), N * 2);
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = (digit(b[2 * i]) << 4) | digit(b[2 * i + 1]);
        }
        out
    }

    // RFC 8439 Appendix A.5 (the Section 2.8 construction with AAD).
    const KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    const NONCE: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const PLAINTEXT: &str =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    #[test]
    fn test_chacha20_poly1305_rfc8439() {
        let expected_ct = hex_arr::<114>(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let expected_tag = hex_arr::<16>("1ae10b594f09e26a7e902ecbd0600691");

        let mut buf = PLAINTEXT.as_bytes().to_vec();
        let aead = ChaChaPoly1305::new(&KEY);
        let tag = aead.encrypt(&NONCE, &AAD, &mut buf);
        assert_eq!(&buf[..], &expected_ct[..], "RFC 8439 AEAD ciphertext");
        assert_eq!(tag, expected_tag, "RFC 8439 AEAD tag");

        // Round trip.
        let mut roundtrip = buf.clone();
        aead.decrypt(&NONCE, &AAD, &mut roundtrip, &tag)
            .expect("valid tag rejected");
        assert_eq!(&roundtrip[..], PLAINTEXT.as_bytes());

        // A wrong tag, a flipped ciphertext byte and a flipped AAD byte must
        // all be rejected, and decryption must not have touched the buffer.
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        let mut untouched = buf.clone();
        assert!(aead
            .decrypt(&NONCE, &AAD, &mut untouched, &bad_tag)
            .is_err());
        assert_eq!(untouched, buf, "failed decrypt modified the buffer");

        let mut tampered = buf.clone();
        tampered[0] ^= 1;
        assert!(aead.decrypt(&NONCE, &AAD, &mut tampered, &tag).is_err());

        let mut bad_aad = buf;
        let mut other_aad = AAD;
        other_aad[0] ^= 1;
        assert!(aead
            .decrypt(&NONCE, &other_aad, &mut bad_aad, &tag)
            .is_err());
    }
}
