use node115_funding_settlement_user::{settle_compact, Position, Timestamp};
use std::collections::VecDeque;

// RE-010 compact-position-settlement, head 4. Reordering the same four
// keys changes both saturation and the winner of the four-way tie.
#[test]
fn wrapped_order_controls_saturation_and_largest() {
    let rates = (0..5).map(|k| (k, 1e24)).collect();
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    for (keys, total, balance) in [
        ([0, 1, 2, 3], i64::MAX - 1, -1),
        ([2, 0, 1, 3], 0, -i64::MAX),
    ] {
        let mut ring = VecDeque::with_capacity(5);
        for k in keys {
            ring.push_back((
                k,
                Position {
                    margin_mode: u8::from(k == 3),
                    isolated_balance: 21 + k as i64,
                    size: if k < 2 { 1 } else { -1 },
                    funding_accumulators: [1, -2, 3],
                },
            ));
        }
        for _ in 0..4 {
            let item = ring.pop_front().unwrap();
            ring.push_back(item);
        }
        assert_eq!(ring.as_slices().0.len(), 1);
        let mut cross = 100;
        let out =
            settle_compact(&mut ring, &rates, &[1; 5], &mut cross, [1; 20], Some(time)).unwrap();
        assert_eq!(
            out.records.iter().map(|r| r.asset).collect::<Vec<_>>(),
            keys
        );
        assert_eq!(out.total_payment, total);
        assert_eq!(out.largest.unwrap().asset, keys[0]);
        assert_eq!(cross, balance);
        assert_eq!(ring[3].1.isolated_balance, i64::MAX);
    }
}

// compact-fault-frontier, head 4, timed index fault in logical slot 3.
#[test]
fn late_bounds_fault_preserves_wrapped_prefix_and_suffix() {
    use node115_funding_settlement_user::Fault;
    let mut ring = VecDeque::with_capacity(5);
    let keys = [10000, 20001, 30000, 40004, 50000];
    for i in [1, 2, 3, 4, 0] {
        ring.push_back((
            keys[i],
            Position {
                margin_mode: (i % 2) as u8,
                isolated_balance: 50 + i as i64,
                size: [2, -1, 2, 0, 2][i],
                funding_accumulators: [i as i64, -(i as i64), 10 + i as i64],
            },
        ));
    }
    ring.rotate_right(1);
    assert_eq!(ring.as_slices().0.len(), 1);
    let before = ring.clone();
    let rates = keys.map(|k| (k, 0.5)).into();
    let mut cross = 100;
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    let err = settle_compact(
        &mut ring,
        &rates,
        &[20, 30, 1 << 63, i64::MAX as u64],
        &mut cross,
        [1; 20],
        Some(time),
    )
    .unwrap_err();
    assert_eq!(err, Fault::OracleIndex { asset: 40004 });
    assert_eq!(cross, 60);
    assert_eq!(ring[1].1.isolated_balance, 66);
    assert_eq!(ring[2].1.funding_accumulators, [22, 18, 32]);
    assert!(ring.iter().skip(3).eq(before.iter().skip(3)));
}
