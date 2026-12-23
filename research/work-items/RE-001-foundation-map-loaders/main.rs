// MIT. Two-map layout from RE-001-foundation-map-pairs, with both tree drains instantiated.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator([u8; 32]);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator([u8; 20]);
pub struct Signature([u64; 8], u8);
use l1_map::L1Map;
#[repr(C)]
pub struct ValueState<A, B> {
    first: L1Map<A, Signature>,
    second: L1Map<B, Signature>,
}
use std::hint::black_box;
type Key = [u8; 32];
type Val = ValueState<Validator, CValidator>;
fn main() {
    black_box(L1Map::<Key, Val>::insert as *const ());
    walk::<Validator>(black_box(Default::default()));
    walk::<CValidator>(black_box(Default::default()));
}
#[inline(never)]
fn walk<K>(m: std::collections::BTreeMap<K, Signature>) {
    for row in m {
        black_box(row);
    }
}

const _: () = {
    assert!(std::mem::size_of::<(Key, Val)>() == 96);
    assert!(std::mem::offset_of!(Val, second) == 32);
    assert!(std::mem::size_of::<(Validator, Signature)>() == 104);
    assert!(std::mem::size_of::<(CValidator, Signature)>() == 96);
};
