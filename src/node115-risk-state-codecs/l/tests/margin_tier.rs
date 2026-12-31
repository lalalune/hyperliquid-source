// SPDX-License-Identifier: MIT
use risk_state_codecs::margin::{MaxLeverage, RawMarginTier};
use risk_state_codecs::qty::{Ntl, NtlPriv};

#[test]
fn margin_tier_messagepack_boundaries() {
    for (bound, leverage, lower_bytes, leverage_bytes) in [
        (0, 1u8, &[0][..], &[1][..]),
        (127, 127, &[127], &[127]),
        (128, 128, &[0xcc, 128], &[0xcc, 128]),
        (256, 255, &[0xcd, 1, 0], &[0xcc, 255]),
        (65536, 1, &[0xce, 0, 1, 0, 0], &[1]),
        (
            u64::MAX,
            255,
            &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255],
            &[0xcc, 255],
        ),
    ] {
        let tier = RawMarginTier {
            lower_bound: Ntl(NtlPriv(bound)),
            max_leverage: MaxLeverage(leverage.try_into().unwrap()),
        };
        let compact = [&[0x92][..], lower_bytes, leverage_bytes].concat();
        let named = [
            &b"\x82\xaalowerBound"[..],
            lower_bytes,
            b"\xabmaxLeverage",
            leverage_bytes,
        ]
        .concat();
        assert_eq!(rmp_serde::to_vec(&tier).unwrap(), compact);
        assert_eq!(rmp_serde::to_vec_named(&tier).unwrap(), named);
    }
    assert!(rmp_serde::from_slice::<RawMarginTier>(&[0x92, 0, 0]).is_err());
}

#[test]
fn exercise_accepts_a_table_with_no_margin_tiers() {
    // (0, RawMarginTable { description: "", margin_tiers: [] }) in
    // positional MessagePack form. This is a valid table, so exercising it
    // must not panic indexing a first tier that does not exist.
    risk_state_codecs::margin::exercise(&[0x92, 0, 0x92, 0xa0, 0x90]);
}
