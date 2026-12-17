//! RE-009 probe (MIT): slice drop of 0x68-byte elements whose only drop glue is a pair of L1 values at +8
//! (model of foundation window 0x5b0d830; macros and the 96/96 instantiation list copied from
//! RE-001-node115-foundation-l1pair-drop-variants/harness).
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

macro_rules! dp { ($($t:ty),*) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* }; }
macro_rules! nx { ($t:ty, $i:ty) => { black_box(<$t as Iterator>::next as fn(&mut $t) -> Option<$i>); }; }
macro_rules! nb { ($t:ty, $i:ty) => { black_box(<$t as DoubleEndedIterator>::next_back as fn(&mut $t) -> Option<$i>); }; }
pub type L1<E, K> = Result<VecDeque<E>, BTreeMap<K, u32>>;

#[repr(C)]
pub struct Elem {
    pub a: u64,
    pub p: (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>),
    pub c: [u64; 4],
}

#[inline(never)]
pub fn drop_slice(v: &mut Vec<Elem>) {
    unsafe { std::ptr::drop_in_place(&mut v[..]) }
}

#[inline(never)]
pub fn drop_vec(v: Vec<Elem>) {
    drop(v)
}

fn main() {
    dp!(btree_map::IntoIter<u64, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12])>, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>), (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12]));
    nx!(btree_map::IntoIter<u64, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12])>, (u64, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12])));
    nb!(btree_map::IntoIter<u64, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12])>, (u64, (L1<[u64; 12], u64>, L1<[u64; 12], [u64; 4]>, [u64; 12])));
    dp!(BTreeMap<u64, u32>, BTreeMap<[u64; 4], u32>);
    nx!(btree_map::IntoIter<u64, u32>, (u64, u32)); nb!(btree_map::IntoIter<u64, u32>, (u64, u32));
    nx!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32)); nb!(btree_map::IntoIter<[u64; 4], u32>, ([u64; 4], u32));
    black_box(drop_slice as fn(&mut Vec<Elem>));
    black_box(drop_vec as fn(Vec<Elem>));
}
