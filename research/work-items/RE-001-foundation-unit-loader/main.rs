// MIT. Compile-only probe for a map of two maps, one with zero-sized entries.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator([u8; 32]);
#[cfg(empty)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Never {}
#[cfg(empty)]
type Small = Never;
#[cfg(not(empty))]
type Small = ();
type Key = [u8; 32];
type Val = (L1Map<Validator, ()>, L1Map<Small, ()>);

fn main() {
    black_box(L1Map::<Key, Val>::insert as *const ());
    walk::<Validator>(black_box(Default::default()));
}
#[inline(never)]
fn walk<K>(m: std::collections::BTreeMap<K, ()>) {
    for row in m {
        black_box(row);
    }
}
const _: () = {
    assert!(std::mem::size_of::<(Key, Val)>() == 96);
    assert!(std::mem::size_of::<(Validator, ())>() == 32);
    assert!(std::mem::size_of::<(Small, ())>() == 0);
};
