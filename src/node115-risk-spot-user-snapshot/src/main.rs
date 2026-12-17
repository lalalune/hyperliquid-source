// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Node #115 risk, 0x3bf5fc0. Only the user map offset and row layouts are modeled.
//! The inner key and value are layout representatives with unknown units.
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone, Debug)]
pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Map<K, V> {
    #[inline(always)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Flat(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, v)| v),
            Self::Tree(t) => t.get(key),
        }
    }
}
impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Flat(VecDeque::new())
    }
}
type User = [u8; 20];
type Inner = Map<u64, u64>;
#[repr(C)]
pub struct Spot {
    prefix: [u64; 170],
    users: Map<User, Inner>,
}
#[inline(never)]
pub fn snapshot(s: &Spot, key: &User) -> Inner {
    s.users.get(key).cloned().unwrap_or_default()
}
fn main() {
    // Keep the search and deque clone available out of line in the comparison build.
    std::hint::black_box(VecDeque::<(u64, u64)>::clone as fn(&_) -> _);
    std::hint::black_box(Map::<User, Inner>::get as for<'a, 'b> fn(&'a _, &'b _) -> Option<&'a _>);
    std::hint::black_box(snapshot as fn(&Spot, &User) -> Inner);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(offset_of!(Spot, users), 0x550);
        assert_eq!(size_of::<(User, Inner)>(), 56);
        assert_eq!(size_of::<Inner>(), 32);
        assert_eq!(size_of::<(u64, u64)>(), 16);
    }

    #[test]
    fn wrapped_outer_map_and_independent_tree() {
        let mut rows = VecDeque::with_capacity(4);
        for n in 0..4 {
            rows.push_back(([n; 20], Map::Tree(BTreeMap::from([(1, n as u64)]))));
        }
        rows.pop_front();
        rows.push_back(([4; 20], Map::Tree(BTreeMap::new())));
        assert!(!rows.as_slices().1.is_empty());
        let s = Spot {
            prefix: [0; 170],
            users: Map::Flat(rows),
        };
        let Map::Tree(mut copy) = snapshot(&s, &[3; 20]) else {
            panic!()
        };
        assert_eq!(copy.remove(&1), Some(3));
        assert_eq!(s.users.get(&[3; 20]).unwrap().get(&1), Some(&3));
        assert!(matches!(snapshot(&s,&[4;20]),Map::Tree(t) if t.is_empty()));
        assert!(matches!(snapshot(&s,&[0;20]),Map::Flat(v) if v.is_empty()));
    }

    #[test]
    fn tree_keys_use_all_twenty_bytes_and_miss_returns_empty_flat() {
        let mut users = BTreeMap::new();
        for n in 0..40 {
            let mut k = [0; 20];
            k[19] = n;
            users.insert(k, Map::Flat(VecDeque::from([(7, n as u64)])));
        }
        let s = Spot {
            prefix: [0; 170],
            users: Map::Tree(users),
        };
        let mut key = [0; 20];
        key[19] = 39;
        let Map::Flat(mut copy) = snapshot(&s, &key) else {
            panic!()
        };
        assert_eq!(copy.pop_front(), Some((7, 39)));
        assert_eq!(s.users.get(&key).unwrap().get(&7), Some(&39));
        key[19] = 40;
        assert!(matches!(snapshot(&s,&key),Map::Flat(v) if v.is_empty()));
    }
}
