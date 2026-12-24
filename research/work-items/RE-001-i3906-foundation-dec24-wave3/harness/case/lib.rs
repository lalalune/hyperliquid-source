//! 0x2d31e50 and 0x2d324a0: TWAP market sweep. MIT.
//! From `use std::cmp` to the end of `take` this is RE-006-i3915-twap-sweep/sweep.rs without its test code.
#![allow(dead_code)]
#[path = "../../../RE-006-node115-priority-range/crate/mymap.rs"]
mod mymap;
use mymap::L1Map;
// SPDX-License-Identifier: MIT
// Independent native-layout candidate. Collection internals are Rust std.
use std::{cmp::Reverse, collections::BinaryHeap, num::NonZeroI32};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u32, pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub NonZeroI32, pub Time);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry(pub Stamp, pub [u8; 20], pub u64);
type User = [u8; 20];
#[repr(C)]
pub struct Tracker(
    BinaryHeap<Reverse<Entry>>,
    L1Map<User, L1Map<u64, [u64; 13]>>,
    filter::L1Map<User, filter::L1Map<u64, [u64; 11]>>,
);
pub enum Reason {
    Text(String),
    First,
    Sweep,
    Third,
}

pub enum Removed {
    Secondary([u64; 11]),
    Live([u64; 13]),
}
pub struct Report(pub User, pub u64, pub Reason, pub Removed);
pub struct Context(pub [u64; 22]);
pub type Journal = Vec<Report>;
unsafe extern "Rust" {
    fn emit(c: &Context, j: &mut Journal, row: Report);
}
#[inline(never)]
fn finish(t: &mut Tracker, u: User, k: u64, r: Reason, c: &Context, j: &mut Journal) {
    let Some(removed) = take(t, u, k) else { return };
    // SAFETY: the final runtime must supply this Rust ABI status/event boundary.
    unsafe { emit(c, j, Report(u, k, r, removed)) }
}
#[unsafe(no_mangle)]
pub fn pending(t: &mut Tracker, market: u64, c: &Context, j: &mut Journal) {
    let keys: Vec<_> =
        t.2.iter()
            .flat_map(|(u, m)| {
                let user = *u;
                let asset = &market;
                m.iter()
                    .filter(move |(_, v)| v[2] == *asset)
                    .map(move |(k, _)| (user, *k))
            })
            .collect();
    for (u, k) in keys {
        finish(t, u, k, Reason::Sweep, c, j);
    }
    let mut keep = Vec::new();
    while let Some(Reverse(entry @ Entry(_, u, k))) = t.0.pop() {
        if check::lookup(t, &u, &k) == Some(market) {
            finish(t, entry.1, entry.2, Reason::Sweep, c, j);
        } else {
            keep.push(Reverse(entry));
        }
    }
    for row in keep {
        t.0.push(row)
    }
}

mod filter {
    use crate::mymap::L1Map as Rows;
    use std::collections::{btree_map, vec_deque};
    pub struct L1Map<K, V>(pub Rows<K, V>);
    enum Inner<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    pub struct Iter<'a, K, V>(Inner<'a, K, V>);

    impl<K, V> L1Map<K, V> {
        pub fn iter(&self) -> Iter<'_, K, V> {
            let inner = match &self.0 {
                Rows::Small(d) => Inner::Small(d.iter()),
                Rows::Large(m) => Inner::Large(m.iter()),
            };
            Iter(inner)
        }
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match &mut self.0 {
                Inner::Small(i) => i.next().map(|(k, v)| (k, v)),
                Inner::Large(i) => i.next(),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match &self.0 {
                Inner::Small(i) => i.size_hint(),
                Inner::Large(i) => i.size_hint(),
            }
        }
    }

    impl<'a, K, V> std::iter::FusedIterator for Iter<'a, K, V> {}
}
mod check {
    use super::*;
    #[inline]
    pub fn lookup(t: &Tracker, u: &User, k: &u64) -> Option<u64> {
        (t.1.get(&u).and_then(|m| m.get(&k))).map(|o| o[0])
    }
}
#[inline(never)]
fn take(t: &mut Tracker, u: User, k: u64) -> Option<Removed> {
    let mut alt = None;
    if let mymap::Entry::Occupied(mut account) = t.2.0.entry(u) {
        alt = account.get_mut().0.remove(&k);
        if account.get().0.is_empty() {
            account.remove_entry();
        }
    }
    let removed = if let Some(order) = alt {
        Removed::Secondary(order)
    } else {
        let Some(orders) = t.1.get_mut(&u) else {
            return None;
        };
        let Some(order) = orders.remove(&k) else {
            return None;
        };
        if orders.is_empty() {
            t.1.remove(&u);
        }
        Removed::Live(order)
    };
    Some(removed)
}

/// Other users of the same lookups. They keep the searches out of line but in the sweep's codegen unit.
/// `count` has the meaning of 0x2d35520. None of these three bodies is claimed here.
pub mod users {
    use super::*;
    #[repr(C)]
    pub struct Maps(pub [u64; 3], pub L1Map<User, L1Map<u64, [u64; 13]>>, pub L1Map<User, L1Map<u64, [u64; 11]>>);
    #[inline(never)]
    pub fn count(t: &Maps, u: &User) -> usize {
        let a = t.1.get(u).map(|m| m.len()).unwrap_or_default();
        let b = t.2.get(u).map(|m| m.len()).unwrap_or_default();
        a.saturating_add(b)
    }
    #[inline(never)]
    pub fn has_live(t: &Maps, u: &User, k: &u64) -> bool {
        t.1.get(u).and_then(|m| m.get(k)).is_some()
    }
    #[inline(never)]
    pub fn has_secondary(t: &Maps, u: &User, k: &u64) -> bool {
        t.2.get(u).and_then(|m| m.get(k)).is_some()
    }
}

#[inline(never)]
pub fn keep() -> usize {
    pending as usize ^ users::count as usize ^ users::has_live as usize ^ users::has_secondary as usize
}
