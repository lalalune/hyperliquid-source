//! `L1Map::split_off` over the withdrawal queue of the staking state. Only the machine code is compared; nothing here is run.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as bb;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod l1_map {
use super::*;
/// Sorted ring for few rows, tree for many.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
impl<K: Ord, V> L1Map<K, V> {
    /// A tree of fewer than 32 rows becomes a ring again.
    fn demote(&mut self) {
        if let Self::Large(tree) = self {
            if tree.len() < 32 { *self = Self::Small(std::mem::take(tree).into_iter().collect()); }
        }
    }
    /// Keep the rows below `key` and return the others. Either half may fall back to a ring.
    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self {
        let mut tail = match self {
            Self::Small(rows) => { let at = rows.partition_point(|(k, _)| k < key); Self::Small(rows.split_off(at)) }
            Self::Large(tree) => Self::Large(tree.split_off(key)),
        };
        self.demote();
        tail.demote();
        tail
    }
}
macro_rules! x8 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
/// Build device: weight for the unit of `L1Map`, so that small units of the library are not merged into it.
pub struct Mark;
impl L1Map<Mark, Mark> { #[inline(never)] pub fn weight(self, x: u64) -> u64 { let mut x = x; x8! { x8! { x8! { bb(x); bb(x); x ^= 1; } } } x } }
}
pub use l1_map::L1Map;

/// The layout and derives of `chrono`'s types: a nonzero date word, the second of the day and the fraction.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NaiveDate { yof: std::num::NonZeroI32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NaiveTime { secs: u32, frac: u32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NaiveDateTime { date: NaiveDate, time: NaiveTime }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnerTime(NaiveDateTime);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(InnerTime);
#[derive(Clone, Copy)]
pub struct Withdrawal { user: [u8; 20], wei: u64 }
pub type Queue = L1Map<Time, Vec<Withdrawal>>;

/// Take the withdrawals that are due out of the queue.
#[inline(never)]
pub fn drain(queue: &mut Queue, now: &Time) -> Queue {
    let later = queue.split_off(now);
    std::mem::replace(queue, later)
}

fn main() {
    bb(drain as fn(&mut Queue, &Time) -> Queue);
    #[cfg(w)] bb(L1Map::<l1_map::Mark, l1_map::Mark>::default().weight(bb(1)));
}
