#![forbid(unsafe_code)]
//! Node #115 `foundation` (#3906) reconstruction for:
//! - `0x5a329e0..0x5a32bd9` (505 B): `<&mut F as FnMut<(&User,)>>::call_mut`
//! - `0x5b7ca10..0x5b7cc7d` (621 B): `<Vec<(User, Val24)> as SpecFromIterNested>::from_iter`

use base::L1Map;
use std::collections::BTreeSet;

#[cfg(not(feature = "control_threshold_99"))]
const VALUE_LIMIT: i64 = 100;
#[cfg(feature = "control_threshold_99")]
const VALUE_LIMIT: i64 = 99;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Val24 {
    pub a: i64,
    pub b: u64,
    pub c: u64,
}

#[repr(C)]
pub struct Outer {
    pub pad: [u8; 0x128],
    pub map: L1Map<User, Val24>,
}

#[inline(never)]
pub fn use_iter(users: &BTreeSet<User>) -> usize {
    let mut n = 0;
    for u in users.iter() {
        n += u.0[0] as usize;
    }
    n
}

#[inline(never)]
pub fn collect_low(outer: &Outer, users: &BTreeSet<User>) -> Vec<(User, Val24)> {
    let r = &outer;
    #[cfg(not(feature = "control_skip_one"))]
    {
        users
            .iter()
            .filter_map(|user| {
                let key = *user;
                r.map
                    .get(&key)
                    .filter(|v| v.a <= VALUE_LIMIT)
                    .map(|v| (*user, *v))
            })
            .collect()
    }
    #[cfg(feature = "control_skip_one")]
    {
        users
            .iter()
            .skip(1)
            .filter_map(|user| {
                let key = *user;
                r.map
                    .get(&key)
                    .filter(|v| v.a <= VALUE_LIMIT)
                    .map(|v| (*user, *v))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn make_outer(map: L1Map<User, Val24>) -> Outer {
        Outer {
            pad: [0u8; 0x128],
            map,
        }
    }

    #[test]
    fn collect_low_threshold_boundary_and_small_large_parity() {
        let samples = [
            (User([1u8; 20]), Val24 { a: i64::MIN, b: 1, c: 2 }),
            (User([2u8; 20]), Val24 { a: -1, b: 3, c: 4 }),
            (User([3u8; 20]), Val24 { a: 99, b: 5, c: 6 }),
            (User([4u8; 20]), Val24 { a: 100, b: 7, c: 8 }),
            (User([5u8; 20]), Val24 { a: 101, b: 9, c: 10 }),
            (User([6u8; 20]), Val24 { a: i64::MAX, b: 11, c: 12 }),
        ];

        let mut ring = VecDeque::new();
        let mut tree = BTreeMap::new();
        let mut query = BTreeSet::new();
        for (u, v) in samples {
            ring.push_back((u, v));
            tree.insert(u, v);
            query.insert(u);
        }
        query.insert(User([9u8; 20]));

        let small_out = collect_low(&make_outer(L1Map::Small(ring)), &query);
        let large_out = collect_low(&make_outer(L1Map::Large(tree)), &query);
        assert_eq!(small_out, large_out);
        assert_eq!(small_out.len(), 4);
        assert_eq!(small_out[0].0, User([1u8; 20]));
        assert_eq!(small_out[1].0, User([2u8; 20]));
        assert_eq!(small_out[2].0, User([3u8; 20]));
        assert_eq!(small_out[3].0, User([4u8; 20]));
        assert_eq!(small_out[3].1.a, 100);
        assert_eq!(use_iter(&query), 1 + 2 + 3 + 4 + 5 + 6 + 9);
    }

    #[test]
    fn collect_low_empty_inputs() {
        let outer = make_outer(L1Map::Small(VecDeque::new()));
        let empty = BTreeSet::new();
        assert!(collect_low(&outer, &empty).is_empty());
        let mut one = BTreeSet::new();
        one.insert(User([7u8; 20]));
        assert!(collect_low(&outer, &one).is_empty());
    }
}
