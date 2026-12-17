// Independently authored MIT layout probes; nominal node types remain unknown.
use std::{collections::{BTreeMap, btree_map::VacantEntry}, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Heap<const N: usize>(Vec<u8>, [u64; N]);
#[repr(C)]
struct Pair<const N: usize>(Vec<u8>, Vec<u8>, [u64; N]);
#[repr(C)]
struct Opaque<T>(T);
impl<T> Drop for Opaque<T> {
    #[inline(never)]
    fn drop(&mut self) { black_box(self); assert!(black_box(true)); }
}
#[allow(dead_code)]
enum Adaptive { Small(Vec<(u64,Vec<u8>)>), Large(BTreeMap<u64,Vec<u8>>) }
#[repr(C)]
struct Nested(Vec<u8>, Adaptive, [u64;3]);
macro_rules! v { ($k:ty,$v:ty) => {
    black_box(BTreeMap::<$k,$v>::insert as *const ());
    black_box(VacantEntry::<$k,$v>::insert as *const ());
    black_box(VacantEntry::<$k,$v>::insert_entry as *const ());
}; }
macro_rules! types { ($k:ty) => {
    v!($k,Nested); v!($k,[u64;10]); v!($k,Heap<7>); v!($k,Pair<4>);
    v!($k,Opaque<std::mem::ManuallyDrop<Heap<7>>>); v!($k,Opaque<Heap<7>>); v!($k,Opaque<[u64;10]>);
}; }
fn main() { types!([u8;20]); types!([u32;5]); }
// Compile-time layout checks; these do not execute the compiled probe.
const _: () = {
    assert!(std::mem::size_of::<[u8;20]>() == 20);
    assert!(std::mem::size_of::<[u32;5]>() == 20);
    assert!(std::mem::align_of::<[u8;20]>() == 1);
    assert!(std::mem::align_of::<[u32;5]>() == 4);
    assert!(std::mem::size_of::<Heap<7>>() == 80);
    assert!(std::mem::size_of::<Pair<4>>() == 80);
    assert!(std::mem::size_of::<Nested>() == 80);
    assert!(std::mem::align_of::<Nested>() == 8);
    assert!(std::mem::size_of::<Opaque<std::mem::ManuallyDrop<Heap<7>>>>() == 80);
};
