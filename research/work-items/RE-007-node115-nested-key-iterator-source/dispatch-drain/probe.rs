use node115_oracle_nested_keys::{
    Map,
    dispatch::{Pending, State, dispatch},
    native_filter::Value,
};
use std::{cmp::Reverse, collections::BinaryHeap};
fn map<K: Ord, V>(rows: Vec<(K, V)>, ring: bool) -> Map<K, V> {
    if ring {
        Map::Ring(rows.into())
    } else {
        Map::Tree(rows.into_iter().collect())
    }
}
fn main() {
    for n in [0, 1, 2, 4, 9, 17, 33] {
        for mode in 0..16 {
            let wanted = if mode & 4 == 0 { 0 } else { u64::MAX };
            let mut pending = BinaryHeap::new();
            for i in 0..n {
                pending.push(Reverse(Pending {
                    stamp: (
                        [1, -2, 3][i % 3].try_into().unwrap(),
                        (i % 2) as u32,
                        (i % 5) as u32,
                    ),
                    address: [(i % 5) as u8; 20],
                    key: ((i * 3) % 7) as u64,
                }));
            }
            let live = map(
                (1..=3)
                    .map(|x| {
                        (
                            [x; 20],
                            map(
                                (1..=5)
                                    .map(|k| {
                                        let mut words = [k; 13];
                                        words[0] = if k % 2 == 0 { 0 } else { u64::MAX };
                                        (k, words)
                                    })
                                    .collect(),
                                mode & 2 != 0,
                            ),
                        )
                    })
                    .collect(),
                mode & 1 != 0,
            );
            let filtered = map(
                vec![(
                    [9; 20],
                    map(
                        (0..2)
                            .map(|k| {
                                (
                                    k,
                                    Value {
                                        prefix: [0; 2],
                                        selection: wanted,
                                        suffix: [0; 8],
                                    },
                                )
                            })
                            .collect(),
                        true,
                    ),
                )],
                true,
            );
            let mut state = State {
                pending,
                live,
                filtered,
            };
            print!("{n} {mode}");
            dispatch(
                &mut state,
                wanted,
                123,
                456,
                |s, address, key, tag, a, b| {
                    print!(
                        " v{}/{}/{}/{a}/{b}/{}",
                        address[0],
                        key,
                        *tag,
                        s.pending.len()
                    );
                    *tag = 0;
                    s.filtered = Map::Tree(Default::default());
                    if mode & 8 != 0 && address[0] != 9 {
                        s.live = Map::Tree(Default::default());
                    }
                },
            );
            for Reverse(p) in state.pending.as_slice() {
                print!(
                    " r{}/{}/{}/{}/{}",
                    p.address[0], p.key, p.stamp.0, p.stamp.1, p.stamp.2
                );
            }
            println!();
        }
    }
}
