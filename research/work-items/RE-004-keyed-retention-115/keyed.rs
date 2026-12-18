// SPDX-License-Identifier: MIT
//! Node #115, 0x44732a0. Field names and opaque regions model only the
//! accesses in the selected FDE and its parallel leaf.
#[allow(dead_code)]
#[path="../RE-007-risk-spot-split/split.rs"]
mod split;
use indexmap::IndexMap;
use rayon::prelude::*;
use split::Map;

#[repr(C)]
pub struct Account {
    header: [u64; 5],
    history: Map<(u64, u64)>,
    rest: [u64; 6],
}

#[repr(C)]
pub struct State {
    prefix: [u64; 12],
    users: IndexMap<[u8; 20], Account>,
    gap: [u8; 0x2f8 - 0xa8],
    history: Map<[u64; 2]>,
}

#[inline(never)]
fn replace(history: &mut Map<(u64, u64)>, key: i32) {
    *history = split::split_b(history, &key);
}

#[inline(never)]
pub fn prune(state: &mut State, key: i32) {
    state.history = split::split(&mut state.history, &key);
    prune_users(state.users.par_values_mut(), key);
}

#[inline(always)]
fn prune_users<'a>(rows: impl ParallelIterator<Item = &'a mut Account>, key: i32) {
    rows.for_each(|a| replace(&mut a.history, key));
}

fn main() {
    std::hint::black_box(prune as fn(&mut State, i32));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(offset_of!(State, users), 0x60);
        assert_eq!(offset_of!(State, history), 0x2f8);
        assert_eq!(offset_of!(Account, history), 0x28);
        assert_eq!(size_of::<Account>(), 120);
        assert_eq!(size_of::<Map<[u64; 2]>>(), 32);
    }

    fn check(count: u8, bound: i32) {
        let keys = [i32::MIN, -1, 0, 1, i32::MAX];
        let mut s = State {
            prefix: [7; 12],
            users: (0..count).map(|n| {
                let iter = keys.map(|k| (k, (n as u64, k as u64)));
                let history = if n % 2 == 0 {
                    Map::Ring(iter.into())
                } else {
                    Map::Tree(iter.into())
                };
                ([n; 20], Account { header: [9; 5], history, rest: [3; 6] })
            }).collect(),
            gap: [0; 0x2f8 - 0xa8],
            history: Map::Tree(keys.map(|k| (k, [k as u64, 5])).into()),
        };
        prune(&mut s, bound);
        let Map::Ring(outer) = s.history else { panic!() };
        let kept = keys.into_iter().filter(|k| *k >= bound);
        assert!(outer.into_iter().eq(kept.clone().map(|k| (k, [k as u64, 5]))));
        assert_eq!(s.users.len(), count as usize);
        for (n, (address, a)) in s.users.into_iter().enumerate() {
            assert_eq!(address, [n as u8; 20]);
            assert_eq!(a.header, [9; 5]);
            assert_eq!(a.rest, [3; 6]);
            let Map::Ring(rows) = a.history else { panic!() };
            assert!(rows.into_iter().eq(kept.clone().map(|k| (k, (n as u64, k as u64)))));
        }
    }

    #[test]
    fn empty_and_single() {
        check(0, -1);
        check(1, i32::MAX);
    }

    #[test]
    fn parallel_signed_boundaries() {
        for k in [i32::MIN, -1, 0, 1, 2, i32::MAX] {
            check(65, k);
        }
    }
}
