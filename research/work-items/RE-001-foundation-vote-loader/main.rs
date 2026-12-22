// MIT. Stand-in nested value from RE-001-foundation-vote-value.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
mod action;
mod allocator;
mod l1_map;
use action::ValidatorL1VoteAction as Key;
use l1_map::L1Map;
use std::{collections::BTreeMap, hint::black_box};
type Address = [u8; 20];
mod maps {
    use super::*;
    type Set = L1Map<Address, ()>;
    pub struct Pair(Set, Set);
    #[repr(C)]
    pub struct Inner(L1Map<(), Pair>, u64);
}
use maps::{Inner, Pair};
type First = L1Map<(), Inner>;
type Second = L1Map<Address, u64>;
#[repr(C)]
pub struct Record(String, First, [u64; 2], Second, [u64; 3]);
fn keep<T: ?Sized>() {
    std::hint::black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
#[unsafe(no_mangle)]
pub fn retain_fields() {
    keep::<Record>();
    keep::<[((), Inner)]>();
    keep::<((), Inner)>();
    keep::<Second>();
    keep::<L1Map<(), Pair>>();
    keep::<std::collections::VecDeque<((), Pair)>>();
    {
        keep::<std::collections::BTreeMap<Address, u64>>();
        keep::<std::collections::BTreeMap<(), Inner>>();
        keep::<std::collections::BTreeMap<(), Pair>>();
        keep::<std::collections::BTreeMap<Address, ()>>();
    }
}
fn main() {
    #[cfg(split)]
    black_box(BTreeMap::<Key, Record>::split_off::<Key> as *const ());
    black_box(collect as *const ());
}
fn collect(rows: Vec<(Key, Record)>) -> BTreeMap<Key, Record> {
    rows.into_iter().collect()
}
const _: () = {
    assert!(size_of::<Key>() == 176);
    assert!(size_of::<Record>() == 128);
};
