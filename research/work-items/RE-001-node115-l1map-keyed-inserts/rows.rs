// MIT. Layout witnesses for three #115 sorted ring and B-tree insertions.
#![allow(dead_code)]
#[cfg(not(control))]
#[path = "../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/mod.rs"]
mod l1_map;
#[cfg(control)]
#[path = "../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;

#[cfg(any(heartbeat, flag))]
type Key = [u8; 20];
#[cfg(digest)]
type Key = [u8; 32];
#[cfg(heartbeat)]
type Value = [u64; 3];
#[cfg(digest)]
type Value = [u64; 9];
#[cfg(flag)]
type Value = (u64, bool);

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn key(last: u8) -> Key {
        let mut k = Key::default();
        *k.last_mut().unwrap() = last;
        k
    }

    #[test]
    fn hit_at_limit_and_next_miss() {
        let mut ring = VecDeque::with_capacity(64);
        for i in 0..64 {
            ring.push_back((key(i), Value::default()));
        }
        let mut map = L1Map::Small(ring);
        let mut changed = Value::default();
        #[cfg(flag)]
        {
            changed.1 = true;
        }
        #[cfg(not(flag))]
        {
            *changed.last_mut().unwrap() = u64::MAX;
        }
        assert_eq!(add(&mut map, key(63), changed), Some(Value::default()));
        assert!(matches!(&map, L1Map::Small(q) if q.len() == 64));
        assert_eq!(add(&mut map, key(64), changed), None);
        assert!(matches!(&map, L1Map::Large(t) if t.len() == 65));
        assert_eq!(add(&mut map, key(63), Value::default()), Some(changed));
    }

    #[test]
    fn demote_before_lookup() {
        for n in [31, 32] {
            let tree: BTreeMap<_, _> = (0..n).map(|i| (key(i), Value::default())).collect();
            let mut map = L1Map::Large(tree);
            assert_eq!(
                add(&mut map, key(0), Value::default()),
                Some(Value::default())
            );
            assert_eq!(matches!(map, L1Map::Small(_)), n == 31);
        }
    }

    #[test]
    fn wrapped_insert() {
        let mut q = VecDeque::with_capacity(8);
        for i in 0..7 {
            q.push_back((key(i), Value::default()));
        }
        q.drain(..5);
        for i in [8, 10] {
            q.push_back((key(i), Value::default()));
        }
        assert!(!q.as_slices().1.is_empty());
        let mut map = L1Map::Small(q);
        assert_eq!(add(&mut map, key(7), Value::default()), None);
        let L1Map::Small(q) = map else { panic!() };
        assert!(q.iter().map(|r| r.0).eq([5, 6, 7, 8, 10].map(key)));
    }
}
