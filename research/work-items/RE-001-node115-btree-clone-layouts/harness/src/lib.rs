//! Stand-in types with the layout and clone code of map records of node #115.
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type User = [u8; 20];

/// Small ring or large tree.
#[derive(Clone)]
pub enum L1<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// Two small maps; the order of these keys plays no part in a clone.
#[derive(Clone)]
pub struct Pair {
    a: L1<u64, u64>,
    b: L1<u64, [u64; 3]>,
}
impl PartialEq for Pair {
    fn eq(&self, _: &Self) -> bool { true }
}
impl Eq for Pair {}
impl PartialOrd for Pair {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}
impl Ord for Pair {
    fn cmp(&self, _: &Self) -> Ordering { Ordering::Equal }
}

/// The fields are cloned one by one: rustc turns the derived clone of a type without parameters into one copy.
#[derive(Clone)]
pub struct Stat<A, B, C, D>(A, B, C, D);
#[derive(Clone)]
pub enum Choice<A, B, C> {
    X(A),
    Y(B),
    Z(C),
}
#[derive(Clone)]
pub struct Flagged {
    flag: bool,
    set: L1<Pair, ()>,
}
/// `last` is cloned first but lies behind the two words that have a spare zero value.
#[derive(Clone)]
pub struct Totals {
    map: L1<User, [u64; 3]>,
    last: u64,
    a: NonZeroU64,
    b: NonZeroU64,
}
#[derive(Clone)]
pub struct Item<A, B>(A, B);
#[derive(Clone)]
pub struct List<T> {
    x: u64,
    items: Vec<T>,
}

macro_rules! users {
    ($($name:ident: $k:ty, $v:ty;)*) => {
        $(pub mod $name {
            use super::*;
            pub fn copy(m: &BTreeMap<$k, $v>) -> BTreeMap<$k, $v> { m.clone() }
            pub fn end(m: BTreeMap<$k, $v>) { drop(m) }
        })*
        pub fn all() { $(std::hint::black_box(($name::copy as fn(&_) -> _, $name::end as fn(_)));)* }
    };
}
users! {
    stat: u64, Stat<[u64; 6], u64, u64, f64>;
    choice: User, Choice<bool, bool, bool>;
    flagged: (), Flagged;
    totals: [u64; 2], Totals;
    totals_pair: (u64, u64), Totals;
    list: u64, Option<List<Item<[u64; 2], u64>>>;
    list_two: u64, Result<List<Item<[u64; 2], u64>>, ()>;
}
