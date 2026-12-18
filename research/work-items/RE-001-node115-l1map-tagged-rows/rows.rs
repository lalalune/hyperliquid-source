//! MIT. The bulk constructor is from RE-001-node115-alt-l1map-bulk.
//! Key and value types model layouts only.
#![allow(dead_code, non_snake_case, non_camel_case_types)]
#[path = "../RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
const SMALL_CAPACITY_THRESHOLD: usize = 64;
use std::collections::VecDeque;
const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 {
        if cfg!(ring) {
            SMALL_CAPACITY_THRESHOLD
        } else {
            0
        }
    } else {
        SMALL_CAPACITY_THRESHOLD
    }
}

/// Sort the rows, refuse duplicate keys, and pick the ring or the tree by length.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

#[path = "../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
use action::VoteGlobalAction as Kind;
type Address = [u8; 20];
struct Pair(L1Map<Address, [u8; 12]>, L1Map<Address, ()>);
struct Outer(Option<Kind>, L1Map<Kind, Pair>);
#[inline(never)]
pub fn keep() {
    std::hint::black_box(from_unique_rows::<(), Outer> as *const ());
    std::hint::black_box(from_unique_rows::<Kind, Pair> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Kind> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Pair> as *const ());
    std::hint::black_box(Kind::eq as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> Pair {
        Pair(
            L1Map::Small([([1; 20], [2; 12])].into()),
            L1Map::Large([([3; 20], ())].into()),
        )
    }

    fn outer(i: u64) -> ((), Outer) {
        let k = Kind::B_(action::Unvalidated(i));
        let map = if i % 2 == 0 {
            L1Map::Small([(k, pair())].into())
        } else {
            L1Map::Large([(k, pair())].into())
        };
        ((), Outer((i != 0).then_some(Kind::K_(true)), map))
    }

    #[test]
    fn layout() {
        assert_eq!(size_of::<Kind>(), 240);
        assert_eq!(size_of::<Option<Kind>>(), 240);
        assert_eq!(size_of::<((), Outer)>(), 272);
        assert_eq!(size_of::<(Kind, Pair)>(), 304);
        assert_eq!(std::mem::offset_of!(Outer, 1), 240);
        assert_eq!(std::mem::offset_of!((Kind, Pair), 1), 240);
        assert_eq!(std::mem::offset_of!(Pair, 1), 32);
        assert_eq!(size_of::<(Address, [u8; 12])>(), 32);
        assert_eq!(size_of::<(Address, ())>(), 20);
    }

    #[test]
    fn empty_ring_singleton_tree() {
        let empty = Vec::<((), Outer)>::with_capacity(7);
        assert!(matches!(from_unique_rows(empty), Some(L1Map::Small(v)) if v.capacity() == 0));
        assert!(matches!(from_unique_rows(vec![outer(0)]), Some(L1Map::Large(m)) if m.len() == 1));
        assert!(matches!(from_unique_rows(vec![(Kind::K_(true), pair())]),
                         Some(L1Map::Large(m)) if m.len() == 1));
    }

    #[test]
    fn reject_duplicates_across_sort_boundary() {
        for n in [2, 3, 20, 21, 64, 65, 257] {
            assert!(from_unique_rows((0..n).map(outer).collect()).is_none());
            let mut rows: Vec<_> = (0..n)
                .rev()
                .map(|i| (Kind::B_(action::Unvalidated(i)), pair()))
                .collect();
            rows[0].0 = Kind::B_(action::Unvalidated(0));
            assert!(from_unique_rows(rows).is_none());
            let rows = (0..n)
                .rev()
                .map(|i| (Kind::B_(action::Unvalidated(i)), pair()))
                .collect();
            let Some(L1Map::Large(m)) = from_unique_rows(rows) else {
                panic!()
            };
            assert!(
                m.keys().eq((0..n)
                    .map(|i| Kind::B_(action::Unvalidated(i)))
                    .collect::<Vec<_>>()
                    .iter())
            );
        }
    }
}
