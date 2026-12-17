//! Node #115 boundary and adversarial tests for `node115-assets` (Issue #3908).
#![forbid(unsafe_code)]

use node115_assets::meta::{
    BUILTIN_MARGIN_TABLE_LIMIT, DeployerFeeShareError, LEGACY_MAINNET_TOKEN_MAX,
    MAINNET_CHAIN_TAG, MAX_DEPLOYER_TRADING_FEE_SHARE_E5, MetaError, SpotTokenMeta,
    is_builtin_margin_table_id, update_deployer_trading_fee_share,
};
use node115_assets::pdi::{PDI_STRIDE, Pdi, Side};
use node115_assets::qtys::{
    Ntl, Ntli, OverflowKind, Px, RecordingOverflowSink, Sz, Szi, Wei,
    scale_nonneg_i64_by_f64_clamped,
};
use node115_assets::wire_qty::{format_wire_decimal, normalize_decimal96_parts};

#[test]
fn builtin_margin_table_limit_is_strictly_below_50() {
    assert_eq!(BUILTIN_MARGIN_TABLE_LIMIT, 50);
    assert!(is_builtin_margin_table_id(0));
    assert!(is_builtin_margin_table_id(49));
    assert!(!is_builtin_margin_table_id(50));
    assert!(!is_builtin_margin_table_id(u32::MAX));
}

#[test]
fn deployer_fee_share_legacy_mainnet_vs_general_transitions() {
    assert_eq!(
        update_deployer_trading_fee_share(0, 0, MAX_DEPLOYER_TRADING_FEE_SHARE_E5 + 1, MAINNET_CHAIN_TAG),
        Err(DeployerFeeShareError::ExceedsMax)
    );
    // Mainnet legacy token (<= 195): initial 0 -> any valid share allowed.
    assert_eq!(
        update_deployer_trading_fee_share(LEGACY_MAINNET_TOKEN_MAX, 0, 50_000, MAINNET_CHAIN_TAG),
        Ok(50_000)
    );
    // Mainnet legacy token cannot reset non-zero share back to 0 or increase/equal.
    assert_eq!(
        update_deployer_trading_fee_share(LEGACY_MAINNET_TOKEN_MAX, 50_000, 0, MAINNET_CHAIN_TAG),
        Err(DeployerFeeShareError::CannotResetLegacy)
    );
    assert_eq!(
        update_deployer_trading_fee_share(LEGACY_MAINNET_TOKEN_MAX, 50_000, 50_000, MAINNET_CHAIN_TAG),
        Err(DeployerFeeShareError::CannotIncrease)
    );
    assert_eq!(
        update_deployer_trading_fee_share(LEGACY_MAINNET_TOKEN_MAX, 50_000, 49_999, MAINNET_CHAIN_TAG),
        Ok(49_999)
    );
    // Non-legacy token (196) or non-mainnet chain allows dropping all the way to 0.
    assert_eq!(
        update_deployer_trading_fee_share(LEGACY_MAINNET_TOKEN_MAX + 1, 10_000, 0, MAINNET_CHAIN_TAG),
        Ok(0)
    );
    assert_eq!(
        update_deployer_trading_fee_share(10, 10_000, 0, 0),
        Ok(0)
    );
    assert_eq!(
        DeployerFeeShareError::CannotResetLegacy.as_str(),
        "cannot reset legacy token fee share"
    );
}

#[test]
fn pdi_namespace_and_side_signed_price_key() {
    assert_eq!(PDI_STRIDE, 10_000);
    assert_eq!(Pdi(0).perp_checked(9_999).map(|p| p.0), Some(9_999));
    assert_eq!(Pdi(1).perp_checked(42).map(|p| p.0), Some(10_042));
    assert_eq!(Pdi(u64::MAX / PDI_STRIDE + 1).perp_checked(0), None);
    assert_eq!(Side::from_raw_byte(0).opposite().as_u8(), 1);
    assert_eq!(Side::from_raw_byte(1).opposite().as_u8(), 0);
    assert_ne!(Side::from_raw_byte(0).signed_price_key(100), Side::from_raw_byte(1).signed_price_key(100));
}

#[test]
fn spot_token_wei_per_sz_and_checked_sz_to_wei_boundaries() {
    let invalid = SpotTokenMeta { sz_decimals: 8, wei_decimals: 6 };
    assert!(matches!(invalid.wei_per_sz(), Err(MetaError::TokenDecimalUnderflow { .. })));

    let eq = SpotTokenMeta { sz_decimals: 6, wei_decimals: 6 };
    assert_eq!(eq.wei_per_sz(), Ok(1));
    assert_eq!(eq.checked_sz_to_wei(u64::MAX), Ok(Some(u64::MAX)));

    let scaled = SpotTokenMeta { sz_decimals: 2, wei_decimals: 8 };
    assert_eq!(scaled.wei_per_sz(), Ok(1_000_000));
    assert_eq!(scaled.checked_sz_to_wei(u64::MAX / 1_000_000 + 1), Ok(None));
}

#[test]
fn decimal96_normalize_zero_coeff_zero_scale_and_flag_masking() {
    // Zero coefficient clears all flags including sign and scale.
    let z = normalize_decimal96_parts(0, 0, 0, 0x8008_abcd);
    assert_eq!(z.coefficient, 0);
    assert_eq!(z.flags, 0);
    assert_eq!(z.observed_words(), [0, 0, 0, 0]);

    // Zero initial scale preserves raw flags verbatim.
    let zs = normalize_decimal96_parts(100, 0, 0, 0x8000_1234);
    assert_eq!(zs.coefficient, 100);
    assert_eq!(zs.flags, 0x8000_1234);

    // Non-zero scale strips trailing tens up to scale and clears non-(sign|scale) bits.
    let nz = normalize_decimal96_parts(12_300, 0, 0, 0x8004_ffff);
    assert_eq!(nz.coefficient, 123);
    assert_eq!(nz.flags, 0x8002_0000);
    assert_eq!(nz.observed_words(), [0x8002_0000, 0, 123, 0]);

    assert_eq!(format_wire_decimal(0, 8), "0");
    assert_eq!(format_wire_decimal(123_450_000, 6), "123.45");
    assert_eq!(format_wire_decimal(5_000_000, 6), "5");
}

#[test]
fn qtys_overflow_sinks_and_clamped_f64_scaling() {
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(Sz(u64::MAX).sat_add(Sz(1), &mut sink), Sz(u64::MAX));
    assert_eq!(Sz(0).sat_sub(Sz(1), &mut sink), Sz(0));
    assert_eq!(Szi(i64::MAX).sat_add(Szi(1), &mut sink), Szi(i64::MAX));
    assert_eq!(Ntl(10).sat_sub(Ntl(20), &mut sink), Ntl(0));
    assert_eq!(Ntli(i64::MIN).checked_neg(), None);
    assert_eq!(sink.events.len(), 4);
    assert!(sink.events.contains(&OverflowKind::UnsignedAdd));
    assert!(sink.events.contains(&OverflowKind::UnsignedSub));
    assert!(sink.events.contains(&OverflowKind::SignedAdd));

    assert!(Szi(5).sign_changed_from_nonzero(Szi(-1)));
    assert!(!Szi(0).sign_changed_from_nonzero(Szi(-1)));
    assert_eq!(Wei::checked_hold_add(Wei(8), Wei(3), Wei(10)), None);
    assert_eq!(Wei::checked_hold_add(Wei(7), Wei(3), Wei(10)), Some(Wei(10)));
    assert_eq!(Px::new_nonzero(0), None);

    assert_eq!(scale_nonneg_i64_by_f64_clamped(-1, 1.0), None);
    assert_eq!(scale_nonneg_i64_by_f64_clamped(100, f64::NAN), Some(0));
    assert_eq!(scale_nonneg_i64_by_f64_clamped(100, f64::INFINITY), Some(0));
    assert_eq!(scale_nonneg_i64_by_f64_clamped(100, -2.0), Some(0));
    assert_eq!(
        scale_nonneg_i64_by_f64_clamped(i64::MAX, 2.0),
        Some(i64::MAX as u64)
    );
}
