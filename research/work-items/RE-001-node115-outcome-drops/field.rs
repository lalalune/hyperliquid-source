#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::IntoIter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type A = M<u64, (Vec<String>, [u64; 15])>;
type B = M<[u8; 20], (Vec<String>, [u64; 7])>;
#[repr(C)]
struct C(String, u64, String, u64, String, String, [u64; 4]);
type D = (String, Vec<String>, Vec<String>, [u64; 4]);
type I = IndexMap<u64, u64>;
pub struct State(
    u64,
    u64,
    u64,
    u8,
    u64,
    u64,
    u8,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u8,
    A,
    B,
    BTreeSet<u64>,
    I,
    I,
    IndexMap<u64, C>,
    IndexMap<u64, D>,
);
const _: () = assert!(size_of::<State>() == 472);
macro_rules! export {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
export!(probe, State);
export!(one,IntoIter<u64,(Vec<String>,[u64;15])>);
