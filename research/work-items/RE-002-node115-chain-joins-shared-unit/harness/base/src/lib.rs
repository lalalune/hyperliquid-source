//! Types, a vector user and filler of a crate below the harness.
use std::collections::{BTreeMap, VecDeque};

pub type User = [u8; 20];

/// A user table: few users in a deque, many in a tree.
pub enum Map<K, V> {
    Short(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// `RawVec::grow_one` is `#[inline(never)]`: an instance of this crate is reused by the crates above.
pub fn push_user(v: &mut Vec<User>, u: User) {
    v.push(u)
}

macro_rules! x8 {
    ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* };
}
/// 2,048 statements for fine steps.
#[inline]
pub fn step<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x ^= N; x ^= N; x ^= N; x ^= N; } } }
    x
}
/// Filler: a long body that compiles to nothing. Every codegen unit that calls it gets its own copy, so it adds weight to that
/// unit when rustc merges the smallest units.
#[inline]
pub fn weight<const N: u64>(x: u64) -> u64 {
    let mut x = x;
    x8! { x8! { x8! { x8! { x8! { x ^= N; } } } } }
    x
}
