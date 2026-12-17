#[path = "../compact_rates.rs"]
mod compact_rates;
use compact_rates::{lookup_rate, search_rate};
use node115_funding_settlement_user::{settle_compact, Fault, Position, Timestamp};
use std::collections::VecDeque;

fn ring<T: Clone>(rows: &[T], split: usize) -> VecDeque<T> {
    let mut out = VecDeque::with_capacity(rows.len());
    out.extend(rows[split..].iter().cloned());
    out.extend(rows[..split].iter().cloned());
    out.rotate_right(split);
    assert_eq!(out.as_slices().0.len(), split);
    out
}

#[test]
fn all_rate_splits_and_unsigned_insertion_points() {
    let keys = [1, 10001, 20001, 1 << 63, u64::MAX - 1];
    assert_eq!(search_rate(&VecDeque::new(), &0), Err(0));
    for n in 1..=keys.len() {
        for split in 1..=n {
            let rates = ring(&keys.map(|k| (k, 1.0))[..n], split);
            for (i, key) in keys[..n].iter().enumerate() {
                assert_eq!(search_rate(&rates, key), Ok(i));
                assert_eq!(search_rate(&rates, &(key - 1)), Err(i));
                assert_eq!(search_rate(&rates, &(key + 1)), Err(i + 1));
            }
        }
    }
}

#[test]
fn independent_wraps_miss_zero_and_untimed_bounds() {
    let time = Timestamp {
        date_word: 1.try_into().unwrap(),
        seconds: 0,
        nanos: 0,
    };
    let rows = [(1, 0.5), (10001, -2.0), (1 << 63, -0.0), (u64::MAX, 1.0)];
    let keys = [1, 10001, 20001, 1 << 63, u64::MAX];
    for split in 1..=rows.len() {
        let rates = ring(&rows, split);
        // Adapt only hits to the tree-based public API.
        let hits = keys
            .iter()
            .filter_map(|k| lookup_rate(&rates, k).map(|r| (*k, r)))
            .collect();
        assert_eq!(lookup_rate(&rates, &20001), None);
        assert_eq!(
            lookup_rate(&rates, &(1 << 63)).unwrap().to_bits(),
            (-0.0f64).to_bits()
        );
        for cut in 1..=keys.len() {
            let mut positions = ring(
                &keys.map(|k| {
                    (
                        k,
                        Position {
                            margin_mode: 0,
                            isolated_balance: 0,
                            size: 1,
                            funding_accumulators: [0; 3],
                        },
                    )
                }),
                cut,
            );
            let mut cross = 100;
            let before = positions.clone();
            // 2^63 % 10000 = 5808 is skipped. MAX % 10000 = 1615 is live.
            let prices = [8; 1616];
            let fault = settle_compact(
                &mut positions,
                &hits,
                &prices[..1615],
                &mut cross,
                [0; 20],
                None,
            );
            assert_eq!(fault.unwrap_err(), Fault::OracleIndex { asset: u64::MAX });
            assert_eq!(positions, before);
            assert_eq!(cross, 100);
            let out = settle_compact(
                &mut positions,
                &hits,
                &prices,
                &mut cross,
                [0; 20],
                Some(time),
            )
            .unwrap();
            assert_eq!(
                out.records
                    .iter()
                    .map(|r| (r.asset, r.payment))
                    .collect::<Vec<_>>(),
                [(1, -4), (10001, 16), (u64::MAX, -8)]
            );
            assert_eq!(out.total_payment, 4);
            assert_eq!(cross, 104);
            for (i, charge) in [4, -16, 0, 0, 8].into_iter().enumerate() {
                assert_eq!(positions[i].1.funding_accumulators, [charge; 3]);
            }
        }
    }
}
