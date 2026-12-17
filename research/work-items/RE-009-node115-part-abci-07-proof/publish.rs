#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
use map::{Iter, L1Map};

impl<K, V> DoubleEndedIterator for Iter<'_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next_back().map(|(k, v)| (k, v)),
            Self::Large(t) => t.next_back(),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    fn split_off(&mut self, key: &K) -> Self {
        let mut tail = match self {
            Self::Small(r) => Self::Small(r.split_off(r.partition_point(|(k, _)| k < key))),
            Self::Large(t) => Self::Large(t.split_off(key)),
        };
        for half in [self, &mut tail] {
            if let Self::Large(t) = half
                && t.len() < 32
            {
                *half = Self::Small(std::mem::take(t).into_iter().collect());
            }
        }
        tail
    }
}
#[unsafe(no_mangle)]
pub fn publish(m: &mut L1Map<u64, [u8; 32]>, key: u64, value: [u8; 32]) {
    insert(m, key, value);
    if m.len() <= 50 {
        return;
    }
    let cutoff = m.iter().rev().nth(49).map(|(k, _)| *k);
    if let Some(cut) = cutoff {
        *m = m.split_off(&cut);
    }
}
#[inline(never)]
fn insert(m: &mut L1Map<u64, [u8; 32]>, key: u64, value: [u8; 32]) -> Option<[u8; 32]> {
    m.insert(key, value)
}
fn main() {
    std::hint::black_box(publish as fn(_, _, _));
}

#[cfg(test)]
#[path = "../../../src/node115-raw-history-retention/lib.rs"]
mod logical;

#[test]
fn compare_to_logical_publication() {
    use std::collections::{BTreeMap, VecDeque};
    for count in [0, 49, 50, 51, 64, 81] {
        let initial: BTreeMap<u64, _> = (1..=count)
            .map(|k| (k * 2, [k as u8; 32]))
            .collect();
        for key in [0, 2, 63, 1 << 63, u64::MAX] {
            let mut expected = initial.clone();
            logical::publish_into(&mut expected, key, [255; 32]);
            let mut cases = vec![L1Map::Large(initial.clone())];
            if count <= 64 {
                let mut rows = VecDeque::with_capacity(count as usize + 1);
                for _ in 0..count / 2 {
                    rows.push_back((0, [0; 32]));
                }
                for row in initial.clone() {
                    if rows.len() == count as usize {
                        rows.pop_front();
                    }
                    rows.push_back(row);
                }
                cases.push(L1Map::Small(rows));
            }
            for mut m in cases {
                assert!(m.iter().eq(initial.iter()));
                publish(&mut m, key, [255; 32]);
                assert!(m.iter().eq(expected.iter()), "count={count} key={key}");
            }
        }
    }
}
