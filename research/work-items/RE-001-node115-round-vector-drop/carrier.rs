#![allow(dead_code)]
// Pair follows RE-009-node115-abci-round-map-cleanup/pair.rs. Other fields model layout only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box as b, ptr::drop_in_place as drop};
type Block = [u64; 9];
pub struct Other(Block);
type K = [u8; 20];
type A = L1Map<K, Other>;
type B = L1Map<K, Block>;
#[repr(C)]
pub struct Pair(u64, A, B, [u64; 4]);
type Id = u64;
#[repr(C)]
struct Data(String, [u64; 6]);
#[repr(C)]
struct Header(String, L1Map<u64, Data>);
type Tail = L1Map<Id, [u8; 12]>;
#[repr(C)]
#[cfg(not(wrong))]
struct Bundle(Header, [u64; 2], Vec<Pair>, Tail);
#[cfg(wrong)]
#[repr(C)]
struct Bundle(Header, [u64; 3], Vec<Pair>, Tail);
fn main() {
    b(drop::<Bundle> as *const ());
    b(drop::<Pair> as *const ());
    b(drop::<Header> as *const ());
    b(IntoIter::<K, Block>::next as *const ());
    b(IntoIter::<Id, [u8; 12]>::next as *const ());
}
#[cfg(not(wrong))]
const _: () = {
    assert!(size_of::<Pair>() == 104);
    assert!(std::mem::offset_of!(Bundle, 2) == 72);
    assert!(std::mem::offset_of!(Bundle, 3) == 96);
};
