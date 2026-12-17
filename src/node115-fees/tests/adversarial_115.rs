//! Node #115 boundary and adversarial tests for `node115-fees` (Issue #3913).
#![forbid(unsafe_code)]

use node115_assets::qtys::{NoopOverflowSink, OverflowKind, RecordingOverflowSink};
use node115_fees::credit::{
    FILL_FEE_INPUT_CAP, FeeCreditMode, FeeDistributionRecord, FeeLedger, FeeScaleError,
    SecondarySplitRow, float_to_u64_node115, tally_millionths,
};
use node115_fees::schedule::{is_monotonically_non_increasing, matches_node115_0x36e1b10};
use node115_fees::tiers::{
    BuilderFeeError, BuilderFeeRegistry, MAX_PERP_BUILDER_FEE_RATE, MAX_SPOT_BUILDER_FEE_RATE,
};

const fn addr(b: u8) -> [u8; 20] {
    [b; 20]
}

#[test]
fn credit_vs_extra_credit_zero_amount_cell_creation_divergence() {
    let mut ledger = FeeLedger::default();
    let mut sink = NoopOverflowSink;

    // 0x3c1a250 (`credit`): amount == 0 returns early and creates NO map entries.
    ledger.credit(addr(1), 0, 0, &mut sink);
    assert!(ledger.primary_cells.is_empty());
    assert!(ledger.secondary_credits.is_empty());

    // 0x3c1a3f0 (`extra_credit`): amount == 0 STILL inserts a zero primary cell!
    ledger.extra_credit(addr(2), 0, 0, &mut sink);
    assert!(ledger.primary_cells.contains_key(&(addr(2), 0)));
    assert_eq!(ledger.primary_cells[&(addr(2), 0)].extra_credit, 0);
    assert!(ledger.secondary_credits.is_empty());
}

#[test]
fn distribute_secondary_1_01_cap_skip_exceeds_remaining_and_underflow_hooks() {
    let mut ledger = FeeLedger::default();
    let mut sink = RecordingOverflowSink::default();

    let rec = FeeDistributionRecord {
        primary: Some((addr(10), 500)),
        secondary: Some((
            vec![
                // f = 101_001 / 100_000 = 1.01001 > 1.01 -> skipped!
                SecondarySplitRow { numerator: 101_001, recipient: addr(21) },
                // f = 60_000 / 100_000 = 0.60 -> 600 of 1000 paid, remaining 400.
                SecondarySplitRow { numerator: 60_000, recipient: addr(22) },
                // f = 50_000 / 100_000 = 0.50 -> p=500 > remaining(400) -> skipped!
                SecondarySplitRow { numerator: 50_000, recipient: addr(23) },
                // f = 10_000 / 100_000 = 0.10 -> p=100 <= 400 -> paid, remaining 300.
                SecondarySplitRow { numerator: 10_000, recipient: addr(24) },
            ],
            1_000,
            addr(99),
        )),
        gross: 10,
        rebate: 20,    // triggers first UnsignedSub
        protocol: 5,   // triggers second UnsignedSub on 0 - 5
    };

    ledger.distribute(addr(1), 7, &rec, &mut sink);

    assert_eq!(
        sink.events.iter().filter(|k| **k == OverflowKind::UnsignedSub).count(),
        2
    );
    // Primary recipient gets credit in primary_cells ONLY (not secondary_credits).
    assert_eq!(ledger.primary_cells[&(addr(10), 7)].credit, 500);
    assert!(!ledger.secondary_credits.contains_key(&(addr(10), 7)));
    // Skipped secondary recipients have no cells.
    assert!(!ledger.primary_cells.contains_key(&(addr(21), 7)));
    assert!(!ledger.primary_cells.contains_key(&(addr(23), 7)));
    // Paid secondary recipients and remainder recipient got both primary & secondary credits.
    assert_eq!(ledger.secondary_credits[&(addr(22), 7)], 600);
    assert_eq!(ledger.secondary_credits[&(addr(24), 7)], 100);
    assert_eq!(ledger.secondary_credits[&(addr(99), 7)], 300);
}

#[test]
fn scale_x100_pre_cap_boundary_and_overflow_rejection() {
    let ok = FeeDistributionRecord {
        primary: Some((addr(1), FILL_FEE_INPUT_CAP)),
        secondary: None,
        gross: FILL_FEE_INPUT_CAP,
        rebate: 0,
        protocol: 0,
    };
    let scaled = ok.scale_x100().expect("at exact pre-x100 cap");
    assert_eq!(scaled.gross, (FILL_FEE_INPUT_CAP) * 100);

    let bad = FeeDistributionRecord {
        primary: None,
        secondary: None,
        gross: (FILL_FEE_INPUT_CAP) + 1,
        rebate: 0,
        protocol: 0,
    };
    assert!(matches!(bad.scale_x100(), Err(FeeScaleError::GrossOverflow)));
}

#[test]
fn schedule_nan_divergence_between_raw_0x36e1b10_and_strict_validator() {
    let with_nan = [0.0005, f64::NAN, 0.0001];
    // Raw x86 `ucomisd; jbe` continues on NaN (`!(next > prev)` is true).
    assert!(matches_node115_0x36e1b10(&with_nan));
    // Strict finite validator rejects NaN.
    assert!(!is_monotonically_non_increasing(&with_nan));

    let inc = [0.0001, 0.0002];
    assert!(!matches_node115_0x36e1b10(&inc));
    assert!(!is_monotonically_non_increasing(&inc));
}

#[test]
fn fee_credit_mode_and_float_to_u64_clamping() {
    assert_eq!(float_to_u64_node115(f64::NAN), 0);
    assert_eq!(float_to_u64_node115(-1.0), 0);
    assert_eq!(float_to_u64_node115(f64::INFINITY), 0);
    assert_eq!(float_to_u64_node115(1e25), u64::MAX);

    assert_eq!(tally_millionths(10_000_000, FeeCreditMode::Identity), (10, 10));
    assert_eq!(tally_millionths(10_000_000, FeeCreditMode::OneFifth), (10, 2));
    assert_eq!(tally_millionths(10_000_000, FeeCreditMode::FloatFactor(f64::NAN)), (10, 0));
    assert_eq!(tally_millionths(10_000_000, FeeCreditMode::FloatFactor(-0.1)), (10, 0));
    assert_eq!(
        FeeCreditMode::FloatFactor(1e20).apply(1_000_000),
        i64::MAX as u64
    );
}

#[test]
fn builder_fee_registry_perp_and_spot_caps() {
    let mut reg = BuilderFeeRegistry::default();
    assert_eq!(
        reg.approve(addr(1), addr(2), -0.0001),
        Err(BuilderFeeError::InvalidRate)
    );
    assert_eq!(
        reg.approve(addr(1), addr(2), f64::NAN),
        Err(BuilderFeeError::InvalidRate)
    );
    assert_eq!(
        reg.approve(addr(1), addr(2), MAX_SPOT_BUILDER_FEE_RATE + 1e-6),
        Err(BuilderFeeError::ExceedsProtocolMax)
    );
    reg.approve(addr(1), addr(2), MAX_SPOT_BUILDER_FEE_RATE).expect("spot max approved");
    // Charge above perp cap (0.001) fails for perp, succeeds for spot.
    assert_eq!(
        reg.validate_charge(&addr(1), &addr(2), MAX_PERP_BUILDER_FEE_RATE + 1e-6, false),
        Err(BuilderFeeError::ExceedsProtocolMax)
    );
    assert!(reg.validate_charge(&addr(1), &addr(2), MAX_SPOT_BUILDER_FEE_RATE, true).is_ok());
}
