include!("../RE-009-node115-abci-history-promote/growth.rs");
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;
type Digest = [u8; 32];
type Tree = BTreeMap<u64, Digest>;
type Row = (u64, Digest);
type History = L1Map<u64, Digest>;
#[repr(align(64))]
struct Wide(u32);
#[inline(never)]
fn update(map: &mut History, h: u64, d: Digest) {
    map.insert(h, d);
}
fn main() {
    use std::hint::black_box as b;
    b(up::build as fn(_) -> _);
    b(up::push as fn(_, _));
    b(Tree::append as fn(&mut _, &mut _));
    b(Tree::pop_first as fn(&mut _) -> _);
    b(Tree::pop_last as fn(&mut _) -> _);
    b(Tree::split_off::<u64> as fn(&mut _, &_) -> _);
    b(Tree::from_iter::<Vec<Row>> as fn(_) -> _);
    b(Tree::from_iter::<std::vec::IntoIter<Row>> as fn(_) -> _);
    b(update as fn(_, _, _));
    b(Tree::from_iter::<std::collections::vec_deque::IntoIter<Row>> as fn(_) -> _);
    b(Vec::<Row>::from_iter::<std::collections::vec_deque::IntoIter<Row>> as fn(_) -> _);
    b(Vec::<Row>::from_iter::<std::collections::btree_map::IntoIter<u64, Digest>> as fn(_) -> _);
    b(Vec::<Wide>::reserve as fn(&mut _, _));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(n: usize, large: bool) -> History {
        let data = (0..n).map(|i| (2 * i as u64, [i as u8; 32]));
        if large {
            History::Large(data.collect())
        } else {
            let mut ring = std::collections::VecDeque::with_capacity(n);
            ring.extend(data);
            ring.rotate_left(n / 2);
            for (i, row) in ring.iter_mut().enumerate() {
                *row = (2 * i as u64, [i as u8; 32]);
            }
            assert!(!ring.as_slices().1.is_empty());
            History::Small(ring)
        }
    }

    #[test]
    fn insert_or_replace() {
        for n in [31, 32, 50, 51, 63, 64, 65] {
            for large in [false, true] {
                for key in [0, 1, 2 * (n - 1) as u64, u64::MAX] {
                    let mut m = rows(n, large);
                    let mut expected: Tree = m.iter().map(|(&k, &v)| (k, v)).collect();
                    let absent = expected.insert(key, [0xfe; 32]).is_none();
                    update(&mut m, key, [0xfe; 32]);
                    assert!(m.iter().eq(expected.iter()));
                    let tree = (large && n >= 32) || (absent && n >= 64);
                    assert_eq!(matches!(m, History::Large(_)), tree);
                }
            }
        }
    }
}
