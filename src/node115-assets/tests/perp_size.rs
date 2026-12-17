use node115_assets::{MetaError, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px};

const ASSET: PerpAsset = PerpAsset(10_000);

fn meta(sz_decimals: u8) -> PerpMeta {
    PerpMeta::new(
        Pdi(1),
        vec![PerpAssetMeta {
            name: String::new(),
            sz_decimals,
            max_leverage: 1,
        }],
    )
}

// #115 0x50beb6f..0x50beba1. Expected bits from the unpack/subtract/add
// sequence and the actual 0x91b7c0 table (RE-004 perp-size packet).
#[test]
fn size_indexes_the_full_byte_while_price_checks_six_minus_decimals() {
    for (decimals, raw, bits) in [
        (7, 10_000_000, 0x3ff0_0000_0000_0000),
        (19, u64::MAX, 0x3ffd_83c9_4fb6_d2ac),
        (20, u64::MAX, 0x3fc7_9ca1_0c92_4223),
        // The stored divisor here differs from rounding 10^25 once.
        (25, u64::MAX, 0x3ebe_f2d0_f5da_7dda),
        (128, (1 << 63) + 1025, 0x294b_ba08_cf8c_979b),
        (255, 1, 0x0afe_07b2_7dd7_8b14),
        (255, u64::MAX, 0x0efe_07b2_7dd7_8b14),
    ] {
        let m = meta(decimals);
        assert_eq!(
            m.sz_to_f64_zero_fast(ASSET, raw).map(f64::to_bits),
            Ok(bits),
            "decimals={decimals}, raw={raw}"
        );
        assert_eq!(
            m.px_to_f64(ASSET, Px(1)),
            Err(MetaError::InvalidPerpSzDecimals(decimals))
        );
    }
}

#[test]
fn unsigned_rounding_at_halfway_and_across_the_u64_ceiling() {
    for (decimals, raw, bits) in [
        (0, (1 << 53) + 1, 0x4340_0000_0000_0000),
        (0, (1 << 53) + 3, 0x4340_0000_0000_0002),
        (0, u64::MAX - 1024, 0x43ef_ffff_ffff_ffff),
        (0, u64::MAX - 1023, 0x43f0_0000_0000_0000),
        (6, u64::MAX, 0x42b0_c6f7_a0b5_ed8d),
    ] {
        assert_eq!(
            meta(decimals)
                .sz_to_f64_zero_fast(ASSET, raw)
                .map(f64::to_bits),
            Ok(bits)
        );
    }
}

#[test]
fn only_zero_bypasses_namespace_and_row_checks() {
    let m = meta(255);
    let convert = |id, raw| m.sz_to_f64_zero_fast(PerpAsset(id), raw).map(f64::to_bits);
    assert_eq!(convert(u64::MAX, 0), Ok(0));
    assert!(matches!(convert(0, 1), Err(MetaError::PdiMismatch { .. })));
    assert_eq!(
        convert(10_001, 1),
        Err(MetaError::PerpOutOfBounds { index: 1, len: 1 })
    );
}
