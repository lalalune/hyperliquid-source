use node115_spot_mark_codec::PriceKey;

// ELF 25d6838..25d6865 and 25e9f18..25ea093. Exercise both sides of
// each width transition and the big-endian payload independently of Rust casts.
#[test]
fn integer_precedes_kind() {
    let cases: &[(u64, &[u8])] = &[
        (0, &[0]),
        (127, &[127]),
        (128, &[0xcc, 128]),
        (255, &[0xcc, 255]),
        (256, &[0xcd, 1, 0]),
        (65535, &[0xcd, 255, 255]),
        (65536, &[0xce, 0, 1, 0, 0]),
        (0xffff_ffff, &[0xce, 255, 255, 255, 255]),
        (1 << 32, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
        (0x0102030405060708, &[0xcf, 1, 2, 3, 4, 5, 6, 7, 8]),
        (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
    ];
    for &(number, encoded) in cases {
        for inner in 0..=255 {
            let name: &[u8] = match inner {
                0 => b"\xa4Spot",
                1 => b"\xa4Mark",
                _ => b"\xacExternalPerp",
            };
            let mut out = vec![0xfe];
            PriceKey::from_serializer_fields(1, inner, number).append_msgpack(&mut out);
            assert_eq!(out, [&b"\xfe\x81\xa1p\x92"[..], encoded, name].concat());
        }
    }
}

// 25d67c2 branches on equality, as does 2751d37 in the scalar child.
#[test]
fn scalar_fallthrough_ignores_number() {
    for outer in (0..=255).filter(|&tag| tag != 1) {
        for inner in 0..=255 {
            let expected: &[u8] = if inner == 1 {
                b"\x81\xa1s\xa8nativePx"
            } else {
                b"\x81\xa1s\xaausdtUsdcPx"
            };
            for n in [0, u64::MAX] {
                let mut out = Vec::with_capacity(64);
                PriceKey::from_serializer_fields(outer, inner, n).append_msgpack(&mut out);
                assert_eq!(out, expected);
            }
        }
    }
}
