use mcu_crypto_asm::keccak::{
    sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256, HmacSha3, KeccakSponge,
    SHAKE_DOMAIN_SEP,
};

#[test]
fn test_sha3_224_empty() {
    let hash = sha3_224(b"");
    let expected = hex::decode("6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_224_abc() {
    let hash = sha3_224(b"abc");
    let expected = hex::decode("e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_384_empty() {
    let hash = sha3_384(b"");
    let expected = hex::decode(
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
    )
    .unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_384_abc() {
    let hash = sha3_384(b"abc");
    let expected = hex::decode(
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    )
    .unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_256_empty() {
    let hash = sha3_256(b"");
    let expected =
        hex::decode("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_256_quick_brown_fox() {
    let hash = sha3_256(b"The quick brown fox jumps over the lazy dog");
    let expected =
        hex::decode("69070dda01975c8c120c3aada1b282394e7f032fa9cf32f4cb2259a0897dfc04").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_512_empty() {
    let hash = sha3_512(b"");
    let expected = hex::decode("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_sha3_512_quick_brown_fox() {
    let hash = sha3_512(b"The quick brown fox jumps over the lazy dog");
    let expected = hex::decode("01dedd5de4ef14642445ba5f5b97c15e47b9ad931326e4b0727cd94cefc44fff23f07bf543139939b49128caf436dc1bdee54fcb24023a08d9403f9b4bf0d450").unwrap();
    assert_eq!(&hash[..], &expected[..]);
}

#[test]
fn test_shake128_quick_brown_fox() {
    let mut out = [0u8; 32];
    shake128(b"The quick brown fox jumps over the lazy dog", &mut out);
    let expected =
        hex::decode("f4202e3c5852f9182a0430fd8144f0a74b95e7417ecae17db0f8cfeed0e3e66e").unwrap();
    assert_eq!(&out[..], &expected[..]);
}

#[test]
fn test_shake256_quick_brown_fox() {
    let mut out = [0u8; 32];
    shake256(b"The quick brown fox jumps over the lazy dog", &mut out);
    let expected =
        hex::decode("2f671343d9b2e1604dc9dcf0753e5fe15c7c64a0d283cbbf722d411a0e36f6ca").unwrap();
    assert_eq!(&out[..], &expected[..]);
}

#[test]
fn test_hmac_sha3_256_rfc_key() {
    // RFC 2104 test key/message, HMAC-SHA3-256.
    let key = [0x0bu8; 20];
    let mut mac = HmacSha3::new(136, 32, &key);
    mac.update(b"Hi There");
    let mut tag = [0u8; 32];
    mac.finalize_into(&mut tag);
    let expected =
        hex::decode("ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb").unwrap();
    assert_eq!(&tag[..], &expected[..]);
}

#[test]
fn test_hmac_sha3_224_long_key() {
    // Key longer than one rate block (200 > 144): exercises key hashing.
    let key = [0xaau8; 200];
    let mut mac = HmacSha3::new(144, 28, &key);
    mac.update(b"data");
    let mut tag = [0u8; 28];
    mac.finalize_into(&mut tag);
    let expected = hex::decode("da2e48503207416f6371f3580465a6b92f20ba0ffcd1e89bb32e0e62").unwrap();
    assert_eq!(&tag[..], &expected[..]);
}

#[test]
fn test_shake128_chunked_squeeze() {
    // 256 bytes squeezed in chunks that cross the 168-byte rate boundary,
    // mirroring embassy-crypto-test's chunked-XOF runner.
    let expected = hex::decode(concat!(
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
        "44c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378",
        "9a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232",
        "a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4",
        "a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49a",
        "cc29082f5647584e6aa01b3f5af057805f973ff8ecb8b226ac32ada6f01c1fcd",
        "4818cb006aa5b4cdb3611eb1e533c8964cacfdf31012cd3fb744d02225b988b4",
        "75375faad996eb1b9176ecb0f8b2871723d6dbb804e23357e50732f5cfc904b1",
    ))
    .unwrap();

    let mut sponge = KeccakSponge::new(168, SHAKE_DOMAIN_SEP);
    sponge.absorb(b"abc");
    let mut reader = sponge.finalize();

    let mut out = [0u8; 256];
    let mut pos = 0;
    for n in [1usize, 7, 168, 33] {
        reader.squeeze(&mut out[pos..pos + n]);
        pos += n;
    }
    reader.squeeze(&mut out[pos..]);
    assert_eq!(&out[..], &expected[..]);
}
