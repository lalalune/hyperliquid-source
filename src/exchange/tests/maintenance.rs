use exchange::{
    begin_block::{Bucket, MainOracleGuard, Maintenance, MaintenanceCall, MissingMainDex},
    clock::ExchangeTime,
    dex_registry::registry::Pdi,
};
use std::time::Duration;

fn stamp(nanos: u32) -> ExchangeTime {
    ExchangeTime::from_words([0xfd0016, 59, nanos]).unwrap()
}

fn bucket(last_bucket: u64) -> Bucket {
    Bucket {
        interval_ms: 1000.try_into().unwrap(),
        last_bucket,
    }
}

#[test]
fn invokes_all_present_wrappers_even_when_disabled() {
    use MaintenanceCall::*;
    let at = stamp(0);
    let current = at.unix_millis() / 1000;
    let mut plan = Maintenance {
        auctions: [
            Some(bucket(0)),
            Some(bucket(current)),
            Some(bucket(current + 1)),
        ],
        prune_votes: bucket(current - 1),
        reset_oi: vec![None, Some(bucket(current)), None, Some(bucket(0))],
    };
    let mut calls = vec![];
    plan.advance(at, |what, enabled| calls.push((what, enabled)));
    assert_eq!(
        calls,
        [
            (GasAuctionRestart(1), false),
            (GasAuctionRestart(0), true),
            (GasAuctionRestart(2), false),
            (PruneExpiredVotes, true),
            (ResetRecentOis(Pdi(1)), false),
            (ResetRecentOis(Pdi(3)), true),
        ]
    );
    assert_eq!(plan.auctions[2], Some(bucket(current + 1)));
    plan.auctions[1] = None;
    calls.clear();
    plan.advance(at, |what, enabled| calls.push((what, enabled)));
    assert_eq!(calls.len(), 5);
    assert!(calls.iter().all(|(_, enabled)| !enabled));
    assert_eq!(calls[0].0, GasAuctionRestart(0));
}

#[test]
fn oracle_checks_both_activation_paths_before_reading_row_zero() {
    let mut guard = MainOracleGuard {
        activation_time: stamp(1),
        delay_seconds: Some(0.125),
        activation_counter: 8,
        base_counter: 1,
        bucket: bucket(0),
    };
    assert_eq!(guard.advance(stamp(0), stamp(1), 5000, None), Ok(false));
    assert_eq!(guard.advance(stamp(1), stamp(1), 7, None), Ok(false));
    assert_eq!(
        guard.advance(stamp(0), stamp(1), 5001, None),
        Err(MissingMainDex)
    );
    assert_eq!(
        guard.advance(stamp(1), stamp(1), 8, None),
        Err(MissingMainDex)
    );
    guard.base_counter = u64::MAX;
    assert_eq!(
        guard.advance(stamp(0), stamp(1), u64::MAX - 1, None),
        Ok(false)
    );
    assert_eq!(
        guard.advance(stamp(0), stamp(1), u64::MAX, None),
        Err(MissingMainDex)
    );
    guard.delay_seconds = None;
    assert_eq!(guard.advance(stamp(1), stamp(1), u64::MAX, None), Ok(false));
    assert_eq!(guard.bucket, bucket(0));
}

#[test]
fn oracle_delay_applies_to_argument_time_at_nanosecond_precision() {
    let mut guard = MainOracleGuard {
        activation_time: stamp(0),
        delay_seconds: Some(0.125),
        activation_counter: 1,
        base_counter: 500,
        bucket: bucket(0),
    };
    let updated = stamp(123);
    let deadline = stamp(125000123);
    assert_eq!(
        guard.advance(stamp(0), stamp(125000122), 1, Some(updated)),
        Ok(false)
    );
    assert_eq!(guard.bucket, bucket(0));
    assert_eq!(
        guard.advance(stamp(0), deadline, 1, Some(updated)),
        Ok(true)
    );
    assert_eq!(
        guard.advance(stamp(0), deadline, 1, Some(updated)),
        Ok(false)
    );
    for delay in [-1., f64::NAN, f64::INFINITY] {
        guard.delay_seconds = Some(delay);
        guard.bucket = bucket(0);
        assert_eq!(guard.advance(stamp(0), updated, 1, Some(updated)), Ok(true));
    }
    assert_eq!(
        stamp(1_000_000_050).deadline(Duration::from_nanos(1)),
        stamp(1_000_000_051)
    );
    assert_eq!(
        stamp(1_999_999_999)
            .deadline(Duration::from_nanos(1))
            .words(),
        [0xfd0016, 60, 0]
    );
    assert_eq!(
        updated.deadline(Duration::MAX),
        updated.deadline(Duration::from_nanos(i64::MAX as u64))
    );
}
