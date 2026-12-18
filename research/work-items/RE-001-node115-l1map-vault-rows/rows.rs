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


// Layout model based on RE-008-node115-vendored-p02-decoders, trackers.rs.
// Fields without observed drop effects are storage witnesses.
type Key = [u8; 20];
enum Relationship {
    Normal,
    Child,
    Parent(std::collections::BTreeSet<Key>),
}

struct Value {
    name: String,
    description: String,
    time: [u32; 3],
    user: Key,
    leader: Key,
    states: L1Map<Key, [u64; 6]>,
    commission: f64,
    closed: bool,
    duration: f64,
    allowed: bool,
    relationship: Relationship,
    close: bool,
    status: bool,
}

#[inline(never)]
pub fn keep() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(from_unique_rows::<Key, Value> as *const ());
    black_box(drop_in_place::<(Key, Value)> as *const ());
    #[cfg(not(no_set_iter))]
    black_box(drop_in_place::<std::collections::btree_set::IntoIter<Key>> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(index: u8) -> (Key, Value) {
        let key = [index; 20];
        let relationship = match index % 3 {
            0 => Relationship::Normal,
            1 => Relationship::Child,
            _ => Relationship::Parent([key].into()),
        };
        let states = if index & 1 == 0 {
            L1Map::Small(VecDeque::from([(key, [0; 6])]))
        } else {
            L1Map::Large([(key, [0; 6])].into())
        };
        (key, Value {
            name: index.to_string(),
            description: String::from("test"),
            time: [0; 3],
            user: key,
            leader: [0; 20],
            states,
            commission: 0.0,
            closed: false,
            duration: 1.0,
            allowed: true,
            relationship,
            close: false,
            status: false,
        })
    }

    #[test]
    fn field_offsets() {
        let r = row(2);
        let base = &r as *const _ as usize;
        assert_eq!(size_of_val(&r), 208);
        assert_eq!(size_of::<(Key, [u64; 6])>(), 72);
        assert_eq!(&r.0 as *const _ as usize - base, 0);
        assert_eq!(&r.1.relationship as *const _ as usize - base, 24);
        assert_eq!(&r.1.name as *const _ as usize - base, 56);
        assert_eq!(&r.1.description as *const _ as usize - base, 80);
        assert_eq!(&r.1.states as *const _ as usize - base, 104);
    }

    #[test]
    fn cutoffs_and_relationships() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            match from_unique_rows((0..n).rev().map(row).collect()).unwrap() {
                L1Map::Small(q) => {
                    assert!(n <= 64);
                    assert!(q.iter().map(|r| r.0[0]).eq(0..n));
                }
                L1Map::Large(m) => {
                    assert!(n > 64);
                    assert!(m.keys().map(|k| k[0]).eq(0..n));
                }
            }
            for k in 0..n.min(3) {
                let duplicate = (0..n).map(row).chain([row(k)]).collect();
                assert!(from_unique_rows(duplicate).is_none());
            }
        }
    }
}
