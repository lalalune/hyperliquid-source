#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, OccupiedEntry};
use std::{hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the outer stride, displacement and a potentially unwinding call are known.
// The callback is a stand-in. Its code is outside the comparison.
#[repr(C)]
struct Payload([u64; 42], fn(&mut [u64; 42]));
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        (self.1)(&mut self.0)
    }
}
#[repr(C)]
struct Row([u64; 2], Payload);
#[repr(C)]
struct Data(Vec<Row>, [u64; 4]);
struct Inner(Arc<String>, Data, u64);
#[repr(C)]
struct Value([u64; 2], Inner);
const _: () = {
    assert!(size_of::<Value>() == 88 && size_of::<Inner>() == 72);
    assert!(std::mem::offset_of!(Inner, 0) == 56 && std::mem::offset_of!(Inner, 1) == 0);
    assert!(size_of::<Row>() == 360 && std::mem::offset_of!(Row, 1) == 16);
};
fn main() {
    black_box(OccupiedEntry::<[u64; 4], Value>::insert as *const ());
    black_box(std::ptr::drop_in_place::<Inner> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<Row>> as *const ());
    black_box(OccupiedEntry::<[u8; 20], L1Map<[u8; 20], u64>>::insert as *const ());
    black_box(l1_map::Entry::<[u64; 4], Inner>::or_insert as *const ());
    black_box(l1_map::VacantEntry::<[u64; 4], Inner>::insert_entry as *const ());
    black_box(owner::release as *const ());
    black_box(OccupiedEntry::<u64, [u64; 14]>::get as *const ());
    black_box(OccupiedEntry::<u64, [u64; 20]>::get_mut as *const ());
    black_box(OccupiedEntry::<[u8; 20], L1Map<[u8; 20], u64>>::get_mut as *const ());
    black_box(OccupiedEntry::<[u64; 4], Value>::get_mut as *const ());
    black_box(OccupiedEntry::<[u8; 20], [u32; 3]>::get as *const ());
    black_box(OccupiedEntry::<[u8; 20], [u32; 3]>::get_mut as *const ());
    black_box(OccupiedEntry::<u64, u64>::get_mut as *const ());
    black_box(OccupiedEntry::<[u64; 2], u64>::get_mut as *const ());
    black_box(OccupiedEntry::<[u64; 22], [u64; 16]>::get_mut as *const ());
    black_box(OccupiedEntry::<u64, [u64; 22]>::get_mut as *const ());
    black_box(OccupiedEntry::<[u64; 4], Inner>::get_mut as *const ());
    black_box(OccupiedEntry::<[u8; 20], [u32; 3]>::insert as *const ());
    black_box(OccupiedEntry::<[u8; 20], [u32; 7]>::insert as *const ());
    black_box(OccupiedEntry::<u64, u64>::insert as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<[u8; 20], u64>> as *const ());
    black_box(
        <std::collections::btree_map::IntoIter<[u8; 20], u64> as Iterator>::next as *const (),
    );
}
