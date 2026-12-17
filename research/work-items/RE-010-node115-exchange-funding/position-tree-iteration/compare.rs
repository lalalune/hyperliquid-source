use positions::{Positions, Slot};
use settlement::{settle, Position, Timestamp};
use std::collections::{BTreeMap, VecDeque};

fn key(i: u64) -> u64 {
    i * 10000
        + if i >= 35 {
            (1u64 << 63).next_multiple_of(10000)
        } else {
            0
        }
}

fn main() {
    for n in [65, 71] {
        let mut tree: BTreeMap<u64, Slot> = (0..n)
            .rev()
            .map(|i| {
                (
                    key(i),
                    [
                        i % 2,
                        200 + i,
                        i.wrapping_sub(37),
                        i,
                        i.wrapping_neg(),
                        9,
                        0,
                        0,
                    ],
                )
            })
            .collect();
        let mut ring = VecDeque::with_capacity(5);
        for i in 0..5 {
            ring.push_back((key(i), [0; 8]));
        }
        ring.pop_front();
        ring.push_back((key(5), [0; 8]));
        assert!(!ring.as_slices().1.is_empty());
        for (i, (&k, v)) in Positions::Small(ring.iter_mut()).enumerate() {
            assert_eq!(k, key(i as u64 + 1));
            v[7] = k;
        }
        assert!(ring.iter().all(|(k, v)| v[7] == *k));
        for start in (0..n).step_by(4) {
            let range = start..n.min(start + 4);
            let rates = range.clone().map(|i| (key(i), 0.25)).collect();
            let mut state = BTreeMap::new();
            let mut iter = Positions::Large(tree.iter_mut());
            for i in 0..n {
                let (&k, v) = iter.next().unwrap();
                assert_eq!(k, key(i));
                v[7] = k;
                state.insert(
                    k,
                    Position {
                        margin_mode: v[0] as u8,
                        isolated_balance: v[1] as i64,
                        size: v[2] as i64,
                        funding_accumulators: [v[3] as i64, v[4] as i64, v[5] as i64],
                    },
                );
            }
            assert!(iter.next().is_none());
            assert!(tree.iter().all(|(k, v)| v[7] == *k));
            let mut cross = 100;
            let time = Timestamp {
                date_word: 0xfd0016.try_into().unwrap(),
                seconds: 59,
                nanos: 501,
            };
            let result = settle(
                &mut state,
                &rates,
                &[1_000_000],
                &mut cross,
                [1; 20],
                Some(time),
            )
            .unwrap();
            print!(
                "{n} {start} {} {} {}",
                result.records.len(),
                result.total_payment as u64,
                cross as u64
            );
            for r in result.records {
                print!(
                    " {} {} {} {}",
                    r.asset, r.payment as u64, r.size as u64, r.notional as u64
                );
            }
            for i in 0..n {
                let p = &state[&key(i)];
                if range.contains(&i) {
                    print!(" {}", p.isolated_balance as u64);
                    for a in p.funding_accumulators {
                        print!(" {}", a as u64);
                    }
                } else {
                    assert_eq!(p.isolated_balance, 200 + i as i64);
                    assert_eq!(p.funding_accumulators, [i as i64, -(i as i64), 9]);
                }
            }
            println!();
        }
    }
}
