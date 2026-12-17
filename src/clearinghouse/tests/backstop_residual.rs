//! RE-007 #3916, #115 caller 0x4474a92. Amounts are signed notional units.
use clearinghouse::{
    liquidation::apply_backstop_residual,
    notional_collector::{collect, FlatCursor, Report, Stop},
};

fn report(rows: Vec<[u64; 4]>) -> Report {
    Report {
        local_consumed: rows.len(),
        rows,
        stop: None,
    }
}

#[test]
fn truncation_remainder_goes_to_first_sorted_difference_only() {
    let positions = [1u64, 0].map(|asset| {
        let mut row = [0; 72];
        row[..8].copy_from_slice(&asset.to_le_bytes());
        row[24..32].copy_from_slice(&1i64.to_le_bytes());
        row
    });
    let mut oracle = [0; 96];
    oracle[32..40].copy_from_slice(&2i64.to_le_bytes());
    let mut cursor = FlatCursor {
        first: &positions,
        second: &[],
        consumed: 0,
    };
    let mut remaining = 5;
    let collected = collect(&mut cursor, &[oracle; 2], 4, 5, &mut remaining);
    assert_eq!(remaining, 1);
    let mut fallback = 40;
    let (rows, overflow) = apply_backstop_residual(collected, remaining, &mut fallback).unwrap();
    assert_eq!(rows, [[0, 1, 1, 2], [1, 1, 0, 2]]);
    assert!(!overflow);
    assert_eq!(fallback, 40);
}

#[test]
fn last_equal_key_survivor_receives_signed_residual_with_saturation() {
    for (initial, delta, expected, overflow) in [
        (i64::MIN + 1, -1, i64::MIN, false),
        (i64::MIN, -1, i64::MIN, true),
        (i64::MAX, 1, i64::MAX, true),
        (-5, 0, -5, false),
    ] {
        let input = report(vec![[3, 9, 9, 9], [3, 2, initial as u64, 7]]);
        let mut fallback = 1;
        let result = apply_backstop_residual(input, delta, &mut fallback).unwrap();
        assert_eq!(result, (vec![[3, 2, expected as u64, 7]], overflow));
        assert_eq!(fallback, 1);
    }
}

#[test]
fn empty_collection_routes_to_account_but_stopped_collection_does_not() {
    for (initial, delta, expected, overflow) in [
        (10, -3, 7, false),
        (i64::MAX, 0, i64::MAX, false),
        (i64::MAX, 1, i64::MAX, true),
        (i64::MIN, -1, i64::MIN, true),
    ] {
        let mut account = initial;
        let result = apply_backstop_residual(report(vec![]), delta, &mut account).unwrap();
        assert_eq!(result, (vec![], overflow));
        assert_eq!(account, expected);
    }
    let mut stopped = report(vec![]);
    stopped.stop = Some(Stop::OracleBounds { key: 5 });
    let mut account = 7;
    assert!(apply_backstop_residual(stopped, 1, &mut account).is_err());
    assert!(apply_backstop_residual(report(vec![[0; 4]; 21]), 1, &mut account).is_err());
    assert_eq!(account, 7);
}
