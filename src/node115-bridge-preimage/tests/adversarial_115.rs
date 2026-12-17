use node115_bridge_preimage::{inner_digest, preimage};

#[test]
fn preimage_zero_and_all_ff_preserve_12_byte_zero_prefix() {
    let zero20 = [0u8; 20];
    let zero32 = [0u8; 32];
    assert_eq!(preimage(&zero20, &zero32), [0u8; 64]);

    let ff20 = [0xffu8; 20];
    let ff32 = [0xffu8; 32];
    let p = preimage(&ff20, &ff32);
    assert_eq!(&p[..12], &[0u8; 12]);
    assert_eq!(&p[12..32], &ff20);
    assert_eq!(&p[32..64], &ff32);
}

#[test]
fn inner_digest_zero_input_matches_keccak256_of_64_zero_bytes() {
    // Known Keccak-256([0u8; 64]): ad3228b676f7d3cd4284a5443f17f1962b36e491b30a40b2405849e597ba5fb5
    let expected: [u8; 32] = [
        0xad, 0x32, 0x28, 0xb6, 0x76, 0xf7, 0xd3, 0xcd, 0x42, 0x84, 0xa5, 0x44, 0x3f, 0x17, 0xf1,
        0x96, 0x2b, 0x36, 0xe4, 0x91, 0xb3, 0x0a, 0x40, 0xb2, 0x40, 0x58, 0x49, 0xe5, 0x97, 0xba,
        0x5f, 0xb5,
    ];
    assert_eq!(inner_digest(&[0u8; 20], &[0u8; 32]), expected);
}

#[test]
fn inner_digest_is_deterministic_and_sensitive_to_every_input_bit() {
    let base20 = [0x11u8; 20];
    let base32 = [0x22u8; 32];
    let base_digest = inner_digest(&base20, &base32);
    assert_eq!(inner_digest(&base20, &base32), base_digest);

    // Flip every bit in input20.
    for byte_idx in 0..20 {
        for bit in 0..8 {
            let mut m20 = base20;
            m20[byte_idx] ^= 1u8 << bit;
            assert_ne!(
                inner_digest(&m20, &base32),
                base_digest,
                "digest collision on input20[{byte_idx}] bit {bit}"
            );
        }
    }

    // Flip every bit in input32.
    for byte_idx in 0..32 {
        for bit in 0..8 {
            let mut m32 = base32;
            m32[byte_idx] ^= 1u8 << bit;
            assert_ne!(
                inner_digest(&base20, &m32),
                base_digest,
                "digest collision on input32[{byte_idx}] bit {bit}"
            );
        }
    }
}

#[test]
fn field_boundary_separation_prevents_cross_field_aliasing() {
    let mut a20 = [0u8; 20];
    a20[19] = 0x01;
    let a32 = [0u8; 32];

    let b20 = [0u8; 20];
    let mut b32 = [0u8; 32];
    b32[0] = 0x01;

    assert_ne!(preimage(&a20, &a32), preimage(&b20, &b32));
    assert_ne!(inner_digest(&a20, &a32), inner_digest(&b20, &b32));
}
