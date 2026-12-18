//! MIT. The bulk constructor is from RE-001-node115-alt-l1map-bulk.
//! Key and value types model layouts only.
#![allow(dead_code)]
#[path = "../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::VecDeque;
const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 {
        0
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


// Storage model following RE-008-node115-vendored-p02-decoders.
use key::Key;
type Hash = [u8; 32];
enum Status {
    Quorum(Hash),
    None,
}
enum Never {}
struct Vote(L1Map<Hash, ()>, L1Map<Never, ()>);
struct Value(Status, L1Map<Hash, Vote>);

#[inline(never)]
pub fn keep() {
    std::hint::black_box(from_unique_rows::<Key, Value> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u8, nonce: u64) -> (Key, Value) {
        let key = Key { user: [id; 20], nonce };
        let vote = Vote(L1Map::Small([([id; 32], ())].into()), L1Map::Small(VecDeque::new()));
        let map = if nonce & 1 == 0 {
            L1Map::Small([([id; 32], vote)].into())
        } else {
            L1Map::Large([([id; 32], vote)].into())
        };
        (key, Value(Status::None, map))
    }

    #[test]
    fn offsets() {
        let r = row(1, 0);
        let base = &r as *const _ as usize;
        assert_eq!(size_of_val(&r), 104);
        assert_eq!(&r.0.nonce as *const _ as usize - base, 0);
        assert_eq!(&r.0.user as *const _ as usize - base, 8);
        assert_eq!(&r.1.1 as *const _ as usize - base, 32);
        assert_eq!(size_of::<(Hash, Vote)>(), 96);
    }

    #[test]
    fn address_then_nonce() {
        let input = vec![row(1, 0), row(0, u64::MAX), row(0, 1), row(0, 0)];
        let Some(L1Map::Small(q)) = from_unique_rows(input) else { panic!() };
        assert!(q.iter().map(|r| (r.0.user[0], r.0.nonce))
            .eq([(0, 0), (0, 1), (0, u64::MAX), (1, 0)]));
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let rows = (0..n).rev().map(|i| row(1, i)).collect();
            match from_unique_rows(rows).unwrap() {
                L1Map::Small(q) => assert!(n <= 64 && q.iter().map(|r| r.0.nonce).eq(0..n)),
                L1Map::Large(m) => assert!(n > 64 && m.keys().map(|k| k.nonce).eq(0..n)),
            }
            if n != 0 {
                let dup = (0..n).chain([0]).map(|i| row(1, i)).collect();
                assert!(from_unique_rows(dup).is_none());
            }
        }
    }
}
