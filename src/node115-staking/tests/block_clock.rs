use node115_staking::StakingPeriodicBuckets;

fn buckets() -> StakingPeriodicBuckets {
    StakingPeriodicBuckets {
        stage_period_ms: 1,
        last_stage_bucket: 0,
        distribute_period_ms: 1_000,
        last_distribute_bucket: 0,
        decay_period_ms: 86_400_000,
        last_decay_bucket: 0,
    }
}

#[test]
fn block_clock_vectors() {
    // (year, ordinal, seconds, nanos, expected elapsed milliseconds).
    // Independently checked against the #115 dispatcher in block-clock/check.py.
    for (year, ordinal, seconds, nanos, expected) in [
        (-400, 366, 86399, 1999999999, 0),
        (0, 1, 0, 0, 0),
        (1969, 365, 86399, 999999999, 0),
        (1969, 365, 86399, 1001000000, 1),
        (1970, 1, 0, 999999, 0),
        (1970, 1, 0, 1000000, 1),
        (1970, 1, 59, 1999999999, 60999),
        (1970, 2, 0, 0, 86400000),
        (1970, 50, 61367, 295000000, 4294967295),
        (1970, 50, 61367, 296000000, 4294967296),
        (2000, 61, 0, 0, 951868800000),
        (2100, 60, 0, 0, 4107542400000),
        (262142, 365, 86399, 999999999, 8210266876799999),
    ] {
        for flags in 0..16 {
            let packed = (year << 13) | (ordinal << 4) | flags;
            let mut b = buckets();
            let mask = b.evaluate_block_time(packed, seconds, nanos);
            assert_eq!(b.last_stage_bucket, expected);
            assert_eq!(b.last_distribute_bucket, expected / 1000);
            assert_eq!(b.last_decay_bucket, expected / 86400000);
            assert_eq!(mask.stage_reward, expected > 0);
            assert_eq!(mask.distribute_staged_rewards, expected >= 1000);
            assert_eq!(mask.decay_staking, expected >= 86400000);
            let saved = b;
            for date in [packed, 1970 << 13 | 1 << 4] {
                let mask = b.evaluate_block_time(date, 0, 0);
                assert!(
                    !mask.stage_reward && !mask.distribute_staged_rewards && !mask.decay_staking
                );
                assert_eq!(b, saved);
            }
        }
    }
}
