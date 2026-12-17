//! RE-008. Native query projection at 0x5a71e20, including the sort/build step.
use node115_consensus::{
    HeartbeatClass::{Age, Missing, Ratio},
    HeartbeatError, HeartbeatRows, HeartbeatSample, query_heartbeat_rows,
};

fn key(i: u32) -> [u8; 20] {
    let mut bytes = [0x4a; 20];
    bytes[16..].copy_from_slice(&i.to_be_bytes());
    bytes
}

fn sample(numerator: f64, age_secs: f64) -> Option<HeartbeatSample> {
    Some(HeartbeatSample {
        numerator,
        denominator: 2.0,
        age_secs,
    })
}

#[test]
fn ratio_precedes_age_and_the_flag_only_disables_ratio() {
    let samples = [
        (key(9), None),
        (key(3), sample(5.0, 181.0)),
        (key(2), sample(4.0, 180.0)),
        (key(5), sample(4.0, 180.5)),
    ];
    for (flag, expected) in [(false, Ratio(2.5)), (true, Age(181.0))] {
        let HeartbeatRows::Ring(rows) = query_heartbeat_rows(samples, 2.0, flag).unwrap() else {
            panic!("three rows fit the ring")
        };
        assert_eq!(
            rows,
            [(key(3), expected), (key(5), Age(180.5)), (key(9), Missing)]
        );
    }
}

#[test]
fn skip_is_filtered_before_last_retained_key_wins() {
    let input = [
        (key(257), sample(7.0, 0.0)),
        (key(2), sample(9.0, 0.0)),
        (key(257), None),
        (key(256), None),
        (key(2), sample(0.0, 190.0)),
        (key(257), sample(12.0, 200.0)),
        (key(2), sample(0.0, 1.0)),
    ];
    let HeartbeatRows::Ring(rows) = query_heartbeat_rows(input, 1.0, false).unwrap() else {
        panic!("three distinct keys")
    };
    assert_eq!(
        rows,
        [
            (key(2), Age(190.0)),
            (key(256), Missing),
            (key(257), Ratio(6.0))
        ]
    );
    assert_eq!(
        query_heartbeat_rows([(key(1), sample(2.0, 180.0))], 1.0, false),
        Ok(HeartbeatRows::Ring(Default::default()))
    );
}

#[test]
fn sort_and_storage_cutovers_use_different_counts() {
    for n in [0, 1, 2, 20, 21, 64, 65, 257] {
        for repetitions in [1, 2, 7] {
            let mut input = Vec::new();
            for pass in 1..=repetitions {
                for i in (0..n).rev() {
                    input.push((key(i), sample((2 * pass) as f64, 0.0)));
                }
            }
            let rows = match query_heartbeat_rows(input, 0.0, false).unwrap() {
                HeartbeatRows::Ring(ring) => {
                    assert!(n <= 64);
                    Vec::from(ring)
                }
                HeartbeatRows::Tree(tree) => {
                    assert!(n > 64);
                    tree.into_iter().collect()
                }
            };
            let expected: Vec<_> = (0..n)
                .map(|i| (key(i), Ratio(repetitions as f64)))
                .collect();
            assert_eq!(rows, expected);
        }
    }
}

#[test]
fn invalid_denominator_fails_before_aggregation() {
    for denominator in [-0.01, f64::NEG_INFINITY, f64::NAN] {
        let bad = HeartbeatSample {
            numerator: 1.0,
            denominator,
            age_secs: 200.0,
        };
        let input = [(key(1), None), (key(1), Some(bad)), (key(1), None)];
        assert_eq!(
            query_heartbeat_rows(input, 0.0, true),
            Err(HeartbeatError::DenominatorNotPositive)
        );
    }
    let zero = HeartbeatSample {
        numerator: f64::NAN,
        denominator: -0.0,
        age_secs: 181.0,
    };
    let HeartbeatRows::Ring(rows) =
        query_heartbeat_rows([(key(1), Some(zero))], 0.0, false).unwrap()
    else {
        panic!("one row")
    };
    assert_eq!(rows, [(key(1), Age(181.0))]);
}
