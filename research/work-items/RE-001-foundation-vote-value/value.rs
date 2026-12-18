#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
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
pub fn drive() {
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
    drive()
}
const _: () = {
    assert!(size_of::<Record>() == 128);
    assert!(std::mem::offset_of!(Record, 1) == 24);
    assert!(std::mem::offset_of!(Record, 3) == 72);
    assert!(size_of::<((), Inner)>() == 40);
    assert!(size_of::<((), Pair)>() == 64);
    assert!(size_of::<(Address, u64)>() == 32);
};
