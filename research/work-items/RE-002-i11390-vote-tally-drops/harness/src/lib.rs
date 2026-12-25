//! Drop code of a tree keyed by a governance vote action (`VoteGlobalAction`) whose rows hold two hybrid maps.
//! The key and the map are the ones of the two packets named below; the map contents are layout stand-ins.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[path = "../../../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../../../RE-001-node115-alt-vote-maps/src/l1_map.rs"]
mod l1_map;

use action::VoteGlobalAction;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, btree_map::IntoIter};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>(pub [u8; N]);

/// Used by `l1_map.rs`.
const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD }
}

/// 32-byte rows of alignment 16 without drop glue, then a set of 20-byte keys.
type Amounts = L1Map<u128, u128>;
type Users = L1Map<Bytes<20>, ()>;
type Votes = (Amounts, Users);

macro_rules! drops { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! steps { ($k:ty, $v:ty) => {
    black_box(<IntoIter<$k, $v> as Iterator>::next as fn(&mut IntoIter<$k, $v>) -> Option<($k, $v)>);
    black_box(<IntoIter<$k, $v> as DoubleEndedIterator>::next_back as fn(&mut IntoIter<$k, $v>) -> Option<($k, $v)>);
}; }

/// The compared functions: `IntoIter::drop` and its `DropGuard`.
#[inline(never)]
pub fn votes() {
    drops!(IntoIter<VoteGlobalAction, Votes>, Votes, BTreeMap<VoteGlobalAction, Votes>);
    steps!(VoteGlobalAction, Votes);
    drops!(BTreeMap<u128, u128>, BTreeMap<Bytes<20>, ()>);
    steps!(u128, u128);
    steps!(Bytes<20>, ());
}

/// Other users of the two maps. With `votes` as the only user, the drop of a row stays a call.
#[cfg(not(no_sharing))]
#[inline(never)]
pub fn sharing() {
    type Row = (Amounts, Users, [u64; 12]);
    drops!(IntoIter<u64, Row>, IntoIter<i64, Row>, Row);
    steps!(u64, Row);
    steps!(i64, Row);
}

/// Other trees. They make the units of `btree::map` and `btree::node` larger than the rest, so that rustc puts
/// `btree::navigate` with `btree::map` and not alone.
#[cfg(not(no_filler))]
#[inline(never)]
pub fn filler() {
    macro_rules! tree { ($($k:ty => $v:ty),*) => { $( drops!(BTreeMap<$k, $v>); steps!($k, $v); )* }; }
    tree!(u8 => u8, u16 => u64, u32 => u32, u8 => u16, u16 => u8, u32 => u8);
}

/// Not compared. It instantiates the sort and the bulk build of the rows, which are part of the grouping too.
pub fn collect(rows: Vec<(VoteGlobalAction, Votes)>) -> BTreeMap<VoteGlobalAction, Votes> {
    rows.into_iter().collect()
}
