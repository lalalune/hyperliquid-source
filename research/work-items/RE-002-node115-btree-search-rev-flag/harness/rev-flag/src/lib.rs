// SPDX-License-Identifier: MIT
//! Stand-in key with the layout and ordering of the BTreeMap key searched by 0x1d660c0 / 0x4d387b0 in node #115.
use std::cmp::Reverse;
use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// One byte: 0 / 1 is the flag of With, 2 (the niche) is Empty. Derived order Empty < With(false) < With(true).
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind { Empty, With(bool) }
/// The map orders its keys in reverse: With(true) < With(false) < Empty.
pub type K = Reverse<Kind>;
pub type V = Vec<u64>;
pub type Tree = BTreeMap<K, V>;
pub fn get<'a>(t: &'a Tree, k: &K) -> Option<&'a V> { t.get(k) }
pub fn insert(t: &mut Tree, k: K, v: V) -> Option<V> { t.insert(k, v) }
pub fn remove(t: &mut Tree, k: &K) -> Option<V> { t.remove(k) }
pub fn direct(t: &mut Tree, k: K) -> &mut V { t.entry(k).or_default() }
