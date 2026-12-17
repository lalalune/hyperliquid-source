#![forbid(unsafe_code)]
//! Payload words model storage only. Round is the sole comparison key.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum History<T> {
    Ring(VecDeque<(u64, T)>),
    Tree(BTreeMap<u64, T>),
}
#[repr(u64)]
pub enum Window<'a, T> {
    Empty,
    Ring(vec_deque::Iter<'a, (u64, T)>),
    Tree(btree_map::Range<'a, u64, T>),
}
#[inline(always)]
fn through<T>(h: &History<T>, q: u64) -> Window<'_, T> {
    match h {
        History::Ring(rows) => {
            let n = rows.partition_point(|row| row.0 <= q);
            Window::Ring(rows.range(..n))
        }
        History::Tree(map) => Window::Tree(map.range(..=q)),
    }
}
pub fn stakes(h: &History<[u64; 7]>, q: u64) -> Window<'_, [u64; 7]> {
    through(h, q)
}
pub fn jailed(h: &History<[u64; 3]>, q: u64) -> Window<'_, [u64; 3]> {
    through(h, q)
}
pub fn last_stake<'a>(
    tree: &mut btree_map::Range<'a, u64, [u64; 7]>,
) -> Option<(&'a u64, &'a [u64; 7])> {
    tree.next_back()
}
pub fn last_jailed<'a>(
    tree: &mut btree_map::Range<'a, u64, [u64; 3]>,
) -> Option<(&'a u64, &'a [u64; 3])> {
    tree.next_back()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inclusive_wrapped_and_tree() {
        let keys = [0, 4, 8, 12, 17, 23, 29, u64::MAX];
        for n in 0..=keys.len() {
            for head in 0..8 {
                let mut rows = VecDeque::with_capacity(8);
                rows.resize(head, (0, [0; 7]));
                for _ in 0..head {
                    rows.pop_front();
                }
                let mut map = BTreeMap::new();
                for &k in &keys[..n] {
                    rows.push_back((k, [k; 7]));
                    map.insert(k, [k; 3]);
                }
                if n == 8 && head > 0 {
                    assert!(!rows.as_slices().1.is_empty());
                }
                let ring = History::Ring(rows);
                let tree = History::Tree(map);
                for q in [0, 1, 3, 4, 11, 17, 28, 29, u64::MAX - 1, u64::MAX] {
                    let expected = keys[..n].iter().copied().filter(|k| *k <= q).next_back();
                    let Window::Ring(mut it) = stakes(&ring, q) else {
                        panic!()
                    };
                    assert_eq!(it.next_back().map(|v| v.1[0]), expected);
                    let Window::Tree(mut it) = jailed(&tree, q) else {
                        panic!()
                    };
                    assert_eq!(last_jailed(&mut it).map(|v| v.1[0]), expected);
                }
            }
        }
    }

    #[test]
    fn deep_tree_and_jailed_ring() {
        let tree = History::Tree((0..2048u64).map(|k| (2 * k + 1, [k; 7])).collect());
        let ring = History::Ring((0..2048u64).map(|k| (2 * k + 1, [k; 3])).collect());
        for q in 0..=4096 {
            let expected = ((q + 1) / 2u64).checked_sub(1);
            let Window::Tree(mut it) = stakes(&tree, q) else {
                panic!()
            };
            assert_eq!(last_stake(&mut it).map(|v| v.1[0]), expected);
            let Window::Ring(mut it) = jailed(&ring, q) else {
                panic!()
            };
            assert_eq!(it.next_back().map(|v| v.1[0]), expected);
        }
    }
}
