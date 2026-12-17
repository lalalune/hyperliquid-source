//! Adversarial and boundary tests for node #115 clearinghouse risk, liquidation,
//! reference oracle deviation, margin tables, and spot balance guards (Issue #3916,
//! target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

use clearinghouse::liquidation::{
    LiquidationAction, backstop_liquidate_position_allocation, classify_liquidation,
};
use clearinghouse::margin_user_state::{
    BUILTIN_MARGIN_TABLE_ID_LIMIT, MarginStateError, MarginTable, MarginTableStore, MarginTier,
};
use clearinghouse::position_risk::{
    MARGIN_TEST_FLOOR, MarginTestInput, MarginTestOutcome, asset_decimal_scale,
    evaluate_margin_test,
};
use clearinghouse::reference_oracle::{
    ReferenceOracleEval, ReferenceOraclePolicy, ReferenceOracleTracker, evaluate_reference_oracle,
    reference_price_deviation,
};
use clearinghouse::spot_clearinghouse::{
    SPOT_GUARD_ERR_INSUFFICIENT_AVAILABLE, SpotBalance, SpotClearinghouse,
};

fn addr(b: u8) -> [u8; 20] {
    [b; 20]
}

#[test]
fn spot_balance_guards_0x3bf4fa0_and_0x3bf4950_overflow_underflow_and_queries() {
    let mut sc = SpotClearinghouse::new();
    let alice = addr(0x11);
    let ghost = addr(0x22);

    // Missing user/token defaults to zero
    assert_eq!(sc.user_balance(&ghost, 0), SpotBalance::default());
    assert!(sc.user_balances(&ghost).is_empty());
    assert!(sc.spot_hold_fits_total(&ghost, 0, 0));
    assert!(!sc.spot_hold_fits_total(&ghost, 0, 1));
    assert_eq!(sc.spot_available_covering(&ghost, 0, 0), Ok(0));
    assert_eq!(
        sc.spot_available_covering(&ghost, 0, 1),
        Err(SPOT_GUARD_ERR_INSUFFICIENT_AVAILABLE)
    );

    // Populate tokens out of order to verify sorted snapshot
    let m = sc.user_states.entry(alice).or_default();
    m.insert(5, SpotBalance { total: 1_000, hold: 400, entry_ntl: 100 });
    m.insert(1, SpotBalance { total: u64::MAX, hold: u64::MAX - 10, entry_ntl: 0 });
    m.insert(3, SpotBalance { total: 50, hold: 90, entry_ntl: 0 }); // corrupted hold > total

    let snap = sc.user_balances(&alice);
    assert_eq!(snap.iter().map(|(t, _)| *t).collect::<Vec<_>>(), vec![1, 3, 5]);

    // Token 5: available = 600
    assert!(sc.spot_hold_fits_total(&alice, 5, 600));
    assert!(!sc.spot_hold_fits_total(&alice, 5, 601));
    assert_eq!(sc.spot_available_covering(&alice, 5, 600), Ok(600));
    assert_eq!(sc.spot_available_covering(&alice, 5, 601), Err(0x14));

    // Token 1: u64::MAX overflow in hold + wei MUST return false (no wrap)
    assert!(sc.spot_hold_fits_total(&alice, 1, 10));
    assert!(!sc.spot_hold_fits_total(&alice, 1, 11));
    assert!(!sc.spot_hold_fits_total(&alice, 1, u64::MAX));
    assert_eq!(sc.spot_available_covering(&alice, 1, 10), Ok(10));
    assert_eq!(sc.spot_available_covering(&alice, 1, 11), Err(0x14));

    // Token 3: hold > total floors available to 0
    assert!(!sc.spot_hold_fits_total(&alice, 3, 0));
    assert_eq!(sc.spot_available_covering(&alice, 3, 0), Ok(0));
    assert_eq!(sc.spot_available_covering(&alice, 3, 1), Err(0x14));
}

#[test]
fn liquidation_0x44dcf80_and_classify_exact_boundaries() {
    // classify_liquidation exact equality boundaries
    assert_eq!(
        classify_liquidation(-1, 100, 66),
        LiquidationAction::AdlDeficit { deficit_usd: 1 }
    );
    assert_eq!(
        classify_liquidation(i64::MIN, 100, 66),
        LiquidationAction::AdlDeficit {
            deficit_usd: 1u64 << 63,
        }
    );
    assert_eq!(
        classify_liquidation(0, 100, 66),
        LiquidationAction::BackstopLiquidate {
            shortfall_to_backstop: 66,
        }
    );
    assert_eq!(
        classify_liquidation(65, 100, 66),
        LiquidationAction::BackstopLiquidate {
            shortfall_to_backstop: 1,
        }
    );
    assert_eq!(
        classify_liquidation(66, 100, 66),
        LiquidationAction::MarketLiquidate {
            shortfall_to_maintenance: 34,
        }
    );
    assert_eq!(
        classify_liquidation(99, 100, 66),
        LiquidationAction::MarketLiquidate {
            shortfall_to_maintenance: 1,
        }
    );
    assert_eq!(classify_liquidation(100, 100, 66), LiquidationAction::Healthy);

    // backstop_liquidate_position_allocation error & saturation paths
    let mut rem = 100i64;
    assert_eq!(
        backstop_liquidate_position_allocation(10_005, 1, &[100, 200], 100, 50, &mut rem),
        Err(MarginStateError::OracleIndexOutOfBounds {
            local_index: 5,
            len: 2,
        })
    );
    assert_eq!(
        backstop_liquidate_position_allocation(0, 1, &[-1], 100, 50, &mut rem),
        Err(MarginStateError::InvalidMarkOrNotionalOverflow)
    );
    assert_eq!(
        backstop_liquidate_position_allocation(0, i64::MAX, &[2], 100, 50, &mut rem),
        Err(MarginStateError::InvalidMarkOrNotionalOverflow)
    );
    // total_abs_ntl == 0 -> Ok(None), remaining untouched
    assert_eq!(
        backstop_liquidate_position_allocation(0, 10, &[100], 0, 50, &mut rem),
        Ok(None)
    );
    assert_eq!(rem, 100);

    // Saturation on allocated_margin - ntli (negative allocated_margin minus positive huge ntli)
    let mut rem_sat = i64::MIN + 5;
    let alloc = backstop_liquidate_position_allocation(
        0,
        i64::MAX / 2,
        &[2],
        (i64::MAX / 2) as u64 * 2,
        1_000,
        &mut rem_sat,
    )
    .unwrap()
    .unwrap();
    assert!(alloc.saturated);
    assert_eq!(rem_sat, i64::MIN);
}

#[test]
fn reference_oracle_0x366f900_strict_threshold_clock_skew_and_modes() {
    let mut tracker = ReferenceOracleTracker::new(5.0);

    // Disabled policy never mutates tracker or alerts
    let r = evaluate_reference_oracle(
        ReferenceOraclePolicy::Disabled,
        None,
        None,
        10_000_000_000,
        &mut tracker,
    );
    assert_eq!(
        r,
        ReferenceOracleEval {
            flagged: false,
            alert_fired: false,
            tracker_cleared: false,
        }
    );
    assert_eq!(tracker.first_violation_ns, None);

    // Exact equality dev == max_diff triggers violation (strict `threshold > dev`)
    // ref=100, cur=110 -> dev = 0.10
    assert!((reference_price_deviation(100, 110).unwrap() - 0.1).abs() < 1e-12);
    assert_eq!(reference_price_deviation(0, 100), None);
    assert_eq!(reference_price_deviation(100, 0), None);

    let r1 = evaluate_reference_oracle(
        ReferenceOraclePolicy::Active {
            max_diff: 0.1,
            alert_enabled: true,
        },
        Some(100),
        Some(110),
        1_000_000_000,
        &mut tracker,
    );
    assert!(r1.flagged);
    assert!(!r1.alert_fired);
    assert_eq!(tracker.first_violation_ns, Some(1_000_000_000));

    // Backwards clock skew (now < first) clamps elapsed to 0.0 -> no alert
    let r_skew = evaluate_reference_oracle(
        ReferenceOraclePolicy::Active {
            max_diff: 0.1,
            alert_enabled: true,
        },
        Some(100),
        Some(120),
        500_000_000,
        &mut tracker,
    );
    assert!(!r_skew.alert_fired);

    // Exactly 5.0s elapsed is NOT > max_duration_secs (5.0)
    let r_eq = evaluate_reference_oracle(
        ReferenceOraclePolicy::Active {
            max_diff: 0.1,
            alert_enabled: true,
        },
        Some(100),
        Some(120),
        6_000_000_000,
        &mut tracker,
    );
    assert!(!r_eq.alert_fired);

    // 5.000000001s elapsed exceeds max_duration_secs -> alert fires
    let r_fire = evaluate_reference_oracle(
        ReferenceOraclePolicy::Active {
            max_diff: 0.1,
            alert_enabled: true,
        },
        Some(100),
        Some(120),
        6_000_000_001,
        &mut tracker,
    );
    assert!(r_fire.flagged);
    assert!(r_fire.alert_fired);

    // Passive mode records violation without flagging or alerting even past max_duration
    let r_passive = evaluate_reference_oracle(
        ReferenceOraclePolicy::Passive { max_diff: -0.5 }, // negative max_diff clamps to 0.0
        Some(100),
        Some(100), // dev = 0.0, threshold = 0.0 -> 0.0 > 0.0 is false -> violation
        20_000_000_000,
        &mut tracker,
    );
    assert!(!r_passive.flagged);
    assert!(!r_passive.alert_fired);
    assert!(!r_passive.tracker_cleared);

    // Returning within tolerance clears tracker
    let r_ok = evaluate_reference_oracle(
        ReferenceOraclePolicy::Active {
            max_diff: 0.05,
            alert_enabled: true,
        },
        Some(100),
        Some(104),
        21_000_000_000,
        &mut tracker,
    );
    assert!(!r_ok.flagged);
    assert!(r_ok.tracker_cleared);
    assert_eq!(tracker.first_violation_ns, None);
    assert_eq!(tracker.last_violation_ns, None);
}

#[test]
fn margin_table_store_and_position_risk_boundaries() {
    // Empty table rejected
    assert_eq!(MarginTable::from_tiers([]), Err(MarginStateError::EmptyMarginTable));
    // Zero leverage rejected
    assert_eq!(MarginTable::simple(0), Err(MarginStateError::ZeroLeverage));

    let mut store = MarginTableStore::new();
    // Built-in IDs are strictly < 50 (1..=49); ID 0 fails ZeroLeverage; ID >= 50 uses custom store
    assert_eq!(store.resolve(0), Err(MarginStateError::ZeroLeverage));
    assert_eq!(
        store.resolve(BUILTIN_MARGIN_TABLE_ID_LIMIT - 1).unwrap().first_tier().unwrap().max_leverage,
        49
    );
    assert_eq!(
        store.resolve(BUILTIN_MARGIN_TABLE_ID_LIMIT),
        Err(MarginStateError::UnknownMarginTableId(50))
    );

    let custom = MarginTable::from_tiers([
        MarginTier { lower_bound: 0, max_leverage: 20, maintenance_deduction: 0 },
        MarginTier { lower_bound: 1_000_000, max_leverage: 10, maintenance_deduction: 25_000 },
    ])
    .unwrap();
    store.insert_custom(51, custom.clone());
    assert_eq!(store.resolve(51).unwrap(), custom);

    // asset_decimal_scale exact boundaries (diff 0..=19)
    assert_eq!(asset_decimal_scale(6, 6), Some(1));
    assert_eq!(asset_decimal_scale(8, 2), Some(1_000_000));
    assert_eq!(asset_decimal_scale(19, 0), Some(10_000_000_000_000_000_000));
    assert_eq!(asset_decimal_scale(20, 0), None);
    assert_eq!(asset_decimal_scale(2, 8), None);

    // evaluate_margin_test (0x469b990) panic/reject/floor (-100) boundaries
    assert_eq!(MARGIN_TEST_FLOOR, -100);
    let base = MarginTestInput {
        route_a: 100,
        route_b: 50,
        account_acc: 100,
        eval_tag: 0,
        extra: 0,
        unit: 10,
        delta: 0,
        third: 0,
        second: 0,
    };
    assert_eq!(evaluate_margin_test(MarginTestInput { route_b: -1, ..base }), None);
    assert_eq!(
        evaluate_margin_test(MarginTestInput { eval_tag: 2, ..base }),
        Some(MarginTestOutcome::Rejected)
    );
    assert_eq!(
        evaluate_margin_test(MarginTestInput {
            route_a: i64::MAX,
            account_acc: -1,
            ..base
        }),
        Some(MarginTestOutcome::Rejected)
    );
    assert_eq!(
        evaluate_margin_test(MarginTestInput { extra: -100, ..base }),
        Some(MarginTestOutcome::Pass)
    );
    assert_eq!(
        evaluate_margin_test(MarginTestInput { extra: -101, ..base }),
        Some(MarginTestOutcome::Fail)
    );
}
