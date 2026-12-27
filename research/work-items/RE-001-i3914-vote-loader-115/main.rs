// MIT. Unit-key vote tracker. Keep the map users in this crate to model
// which cleanup functions are shared by the bulk loader.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod allocator;
mod l1_map;
use action::VoteGlobalAction as Action;
use l1_map::L1Map;
use std::{
    collections::{BTreeMap, btree_map::IntoIter},
    hint::black_box,
};

type Digests = L1Map<[u8; 32], ()>;
type Addresses = L1Map<[u8; 20], ()>;
type Votes = (Digests, Addresses);
type Record = (Option<Action>, L1Map<Action, Votes>);
type Other = (Digests, Addresses, [u64; 12]);

macro_rules! keep {
    ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* };
}
macro_rules! steps {
    ($k:ty, $v:ty) => {
        black_box(
            <IntoIter<$k, $v> as Iterator>::next as fn(&mut IntoIter<$k, $v>) -> Option<($k, $v)>,
        );
        black_box(
            <IntoIter<$k, $v> as DoubleEndedIterator>::next_back
                as fn(&mut IntoIter<$k, $v>) -> Option<($k, $v)>,
        );
    };
}

fn main() {
    steps!(u64, Other);
    steps!(i64, Other);
    // Additional monomorphizations affect codegen partitioning.
    keep!(BTreeMap<u8,u8>);
    steps!(u8, u8);
    keep!(BTreeMap<u16,u64>);
    steps!(u16, u64);
    keep!(BTreeMap<u32,u32>);
    steps!(u32, u32);
    keep!(BTreeMap<u8,u16>);
    steps!(u8, u16);
    #[cfg(not(control))]
    {
        keep!(BTreeMap<u16,u8>);
        steps!(u16, u8);
    }
    keep!(IntoIter<u64,Other>,IntoIter<i64,Other>,Digests,Addresses);
    steps!([u8; 32], ());
    steps!([u8; 20], ());
    steps!(Action, Votes);
    black_box(BTreeMap::<(), Record>::split_off::<()> as *const ());
    walk(black_box(Default::default()));
    black_box(collect as *const ());
}

#[inline(never)]
fn walk(m: BTreeMap<Action, Votes>) {
    for row in m {
        black_box(row);
    }
}
fn collect(rows: Vec<((), Record)>) -> BTreeMap<(), Record> {
    rows.into_iter().collect()
}
const _: () = {
    assert!(size_of::<Action>() == 240);
    assert!(size_of::<Record>() == 272);
};
