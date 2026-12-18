#![allow(dead_code)]
use std::{
    cell::UnsafeCell, collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place,
};
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
// Layout strategy from RE-001-node115-foundation-drop-layouts/probe/node.rs.
#[repr(u32)]
enum Flag {
    A,
    B,
}
type Words = UnsafeCell<Option<Vec<[u64; 4]>>>;
#[repr(C)]
struct Detail(Flag, [u64; 4], Words, [u64; 9]);
#[repr(C)]
struct Header(Flag, [u64; 5], Option<Detail>);
#[repr(C)]
struct Tail(Words, [u64; 10]);
struct Side(Tail, Header);
#[repr(C)]
struct Pair<const N: usize>(Side, Side, [u64; N]);
const _: () = assert!(size_of::<Side>() == 288 && std::mem::offset_of!(Side, 0) == 184);
#[repr(C)]
struct Row<const N: usize>([u64; 2], Payload<N>);
#[repr(C)]
struct Payload<const N: usize>([u64; N]);
// Opaque, potentially unwinding payload cleanups. No implementation claim.
unsafe extern "C-unwind" {
    fn release_a(p: *mut u8);
    fn release_b(p: *mut u8);
}
impl<const N: usize> Drop for Payload<N> {
    #[cfg_attr(control, inline(always))]
    #[cfg_attr(not(control), inline(never))]
    fn drop(&mut self) {
        unsafe {
            if N == 39 {
                release_a(std::ptr::from_mut(self).cast());
            } else {
                release_b(std::ptr::from_mut(self).cast());
            }
        }
    }
}
#[inline(never)]
fn retain<K, V>() {
    black_box(drop_in_place::<IntoIter<K, Vec<V>>> as *const ());
    black_box(IntoIter::<K, Vec<V>>::next as *const ());
}
const _: () = {
    assert!(size_of::<Pair<9>>() == 648 && size_of::<Pair<7>>() == 632);
    assert!(size_of::<Row<39>>() == 328 && size_of::<Row<42>>() == 352);
    assert!(std::mem::offset_of!(Header, 2) == 48 && std::mem::offset_of!(Detail, 2) == 40);
};
fn main() {
    retain::<[u64; 2], Pair<9>>();
    retain::<u64, Pair<7>>();
    retain::<[u8; 12], Row<39>>();
    retain::<[u8; 20], Row<42>>();
}
