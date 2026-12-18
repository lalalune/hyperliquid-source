// MIT. Tests execute independently compiled Rust, never captured code.
extern crate node115_funding_settlement_user as f;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;

fn wrapped<T: Clone>(values: &[T], head: usize, capacity: usize, dummy: T) -> VecDeque<T> {
    assert!(values.len() <= capacity);
    let mut q = VecDeque::with_capacity(capacity);
    for _ in 0..capacity {
        q.push_back(dummy.clone());
    }
    for _ in 0..head {
        let x = q.pop_front().unwrap();
        q.push_back(x);
    }
    q.truncate(values.len());
    for (slot, value) in q.iter_mut().zip(values) {
        *slot = value.clone();
    }
    q
}
fn position(size: i64) -> f::Position {
    f::Position {
        margin_mode: 0,
        isolated_balance: 90,
        size,
        funding_accumulators: [0; 3],
    }
}
fn timestamp() -> Option<f::Timestamp> {
    Some(f::Timestamp {
        date_word: NonZeroU32::new(1).unwrap(),
        seconds: 2,
        nanos: 3,
    })
}
#[test]
fn every_head_and_length_unsigned_search() {
    let mut cases = 0;
    let mut split_cases = 0;
    let mut signed_mutant = 0;
    let mut first_slice_mutant = 0;
    for len in 0..=32 {
        let values: Vec<_> = (0..len)
            .map(|i| {
                let key = if i < 16 {
                    i * 2
                } else {
                    u64::MAX - 2 * (31 - i)
                };
                (key, f64::from_bits(0x7ff8_0000_0000_0001 + i))
            })
            .collect();
        for head in 0..64 {
            // Allocate enough, then rotate a full deque and truncate: no growth.
            let mut q = VecDeque::with_capacity(64);
            for _ in 0..64 {
                q.push_back((0, 0.0));
            }
            for _ in 0..head {
                let x = q.pop_front().unwrap();
                q.push_back(x);
            }
            q.truncate(len as usize);
            for (slot, value) in q.iter_mut().zip(&values) {
                *slot = *value;
            }
            let (first, second) = q.as_slices();
            split_cases += usize::from(!second.is_empty());
            let keys = (0..=65).chain([u64::MAX, u64::MAX - 1, 1 << 63, (1 << 63) - 1]);
            for key in keys {
                let expected = match values.iter().position(|r| r.0 == key) {
                    Some(i) => Ok(i),
                    None => Err(values.iter().take_while(|r| r.0 < key).count()),
                };
                assert_eq!(
                    f::compact_rate_index(&q, &key),
                    expected,
                    "len={len} head={head} key={key}"
                );
                if let Ok(i) = expected {
                    assert_eq!(q[i].1.to_bits(), values[i].1.to_bits());
                }
                signed_mutant += usize::from(
                    q.binary_search_by(|r| (r.0 as i64).cmp(&(key as i64))) != expected,
                );
                first_slice_mutant +=
                    usize::from(first.binary_search_by(|r| r.0.cmp(&key)) != expected);
                cases += 1;
            }
        }
    }
    assert!(split_cases > 400);
    assert!(signed_mutant > 0 && first_slice_mutant > 0);
    println!(
        "search_cases={cases} split_shapes={split_cases} signed_order_mutant={signed_mutant} first_slice_mutant={first_slice_mutant}"
    );
}
#[test]
fn full_asset_keys_and_rate_bits_drive_state() {
    let rates = wrapped(
        &[
            (10_000, 1.0),
            (20_000, -0.5),
            (30_000, f64::from_bits(0x7ff8000000000042)),
        ],
        3,
        6,
        (0, 0.0),
    );
    let mut positions = wrapped(
        &[
            (20_000, position(2)),
            (10_000, position(3)),
            (30_000, position(1)),
            (40_000, position(1)),
        ],
        5,
        7,
        (0, position(0)),
    );
    // Move full deques to ensure both rate and position stores cross the boundary.
    let mut rate_ring = VecDeque::with_capacity(4);
    for _ in 0..3 {
        rate_ring.push_back((0, 0.0));
    }
    rate_ring.extend(rates.iter().take(1).copied());
    for _ in 0..3 {
        rate_ring.pop_front();
    }
    rate_ring.extend(rates.iter().skip(1).copied());
    assert!(!rate_ring.as_slices().1.is_empty());
    assert!(!positions.as_slices().1.is_empty());
    let mut balance = 100;
    let out = f::settle_compact_rates(
        &mut positions,
        &rate_ring,
        &[10],
        &mut balance,
        [5; 20],
        timestamp(),
    )
    .unwrap();
    assert_eq!(balance, 80);
    assert_eq!(
        out.records
            .iter()
            .map(|r| (r.asset, r.payment))
            .collect::<Vec<_>>(),
        [(20_000, 10), (10_000, -30), (30_000, 0)]
    );
    assert_eq!(out.records[2].rate.to_bits(), 0x7ff8000000000042);
    assert_eq!(out.total_payment, -20);
    assert_eq!(out.largest.unwrap().asset, 10_000);
    assert_eq!(positions[0].1.funding_accumulators, [-10; 3]);
    assert_eq!(positions[1].1.funding_accumulators, [30; 3]);
    // The same modulo-10000 key would select the wrong rate for these assets.
    assert_ne!(rate_ring[0].1.to_bits(), rate_ring[1].1.to_bits());
}
#[test]
fn absence_signed_zero_and_fault_frontier() {
    let rates = VecDeque::from([(0, 1.0), (1, -0.0), (2, 0.0), (3, f64::NAN)]);
    let original = VecDeque::from([
        (0, position(2)),
        (1, position(9)),
        (2, position(9)),
        (3, position(0)),
    ]);
    let mut rows = original.clone();
    let mut balance = 100;
    assert_eq!(
        f::settle_compact_rates(&mut rows, &rates, &[10], &mut balance, [0; 20], None).unwrap_err(),
        f::Fault::OracleIndex { asset: 3 }
    );
    assert_eq!(rows, original);
    assert_eq!(balance, 100);
    let mut rows = original.clone();
    assert_eq!(
        f::settle_compact_rates(&mut rows, &rates, &[10], &mut balance, [0; 20], timestamp())
            .unwrap_err(),
        f::Fault::OracleIndex { asset: 3 }
    );
    assert_eq!(balance, 80);
    assert_eq!(rows[0].1.funding_accumulators, [20; 3]);
    assert_eq!(rows[1], original[1]);
    assert_eq!(rows[2], original[2]);
    let mut rows = VecDeque::from([(0, position(1))]);
    assert_eq!(
        f::settle_compact_rates(&mut rows, &rates, &[u64::MAX], &mut balance, [0; 20], None)
            .unwrap_err(),
        f::Fault::NotionalRange { asset: 0 }
    );
}
#[test]
fn compact_rate_storage_matches_existing_tree_contract() {
    for seed in 0..256u64 {
        let rates: VecDeque<_> = (0..12u64)
            .filter(|k| (k + seed) % 5 != 0)
            .map(|k| {
                (
                    k * 10_000,
                    match (k + seed) % 7 {
                        0 => f64::NAN,
                        1 => f64::INFINITY,
                        2 => -0.0,
                        3 => 1e25,
                        4 => -1e25,
                        5 => 0.125,
                        _ => -0.5,
                    },
                )
            })
            .collect();
        let tree: BTreeMap<_, _> = rates.iter().copied().collect();
        let mut a: VecDeque<_> = (0..12u64)
            .rev()
            .map(|k| {
                let mut p = position((k as i64 - 6) * 100);
                p.margin_mode = ((k + seed) % 3) as u8;
                (k * 10_000, p)
            })
            .collect();
        let mut b = a.clone();
        let mut x = 100;
        let mut y = x;
        let time = if seed % 3 == 0 { None } else { timestamp() };
        let aa = f::settle_compact_rates(&mut a, &rates, &[100], &mut x, [1; 20], time).unwrap();
        let bb = f::settle_compact(&mut b, &tree, &[100], &mut y, [1; 20], time).unwrap();
        assert_eq!(
            (a, x, aa.total_payment, aa.largest),
            (b, y, bb.total_payment, bb.largest)
        );
        assert_eq!(aa.records.len(), bb.records.len());
        for (a, b) in aa.records.iter().zip(&bb.records) {
            assert_eq!(
                (
                    a.asset,
                    a.payment,
                    a.size,
                    a.rate.to_bits(),
                    a.notional,
                    a.user,
                    a.time
                ),
                (
                    b.asset,
                    b.payment,
                    b.size,
                    b.rate.to_bits(),
                    b.notional,
                    b.user,
                    b.time
                )
            );
        }
    }
}
