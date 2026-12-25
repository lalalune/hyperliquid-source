#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(u64)]
enum Tag {
    A,
    B,
}
#[repr(C)]
struct Triple(Vec<[u64; 2]>, Vec<[u64; 2]>, Vec<[u64; 2]>, u64);
type Key = [u8; 20];
type X = M<Key, [u64; 2]>;
type Y = M<Key, [u32; 9]>;
#[repr(u32)]
enum E32 {
    A,
    B,
}
#[repr(u16)]
enum E16 {
    A,
    B,
}
#[repr(C)]
struct A16(E16, [u8; 6], u64);
#[repr(C)]
struct B16(E32, u32, u64);
#[repr(C)]
struct T8(bool, [u8; 7]);
#[repr(C, align(8))]
struct Last(T8);
pub struct State(
    X,
    Triple,
    (Tag, u64),
    A16,
    bool,
    bool,
    B16,
    std::num::NonZeroU64,
    [u32; 3],
    BTreeSet<Key>,
    Y,
    Last,
);
const _: () = assert!(size_of::<State>() == 248);
macro_rules! export {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
export!(probe, State);
export!(one, std::collections::btree_set::IntoIter<Key>);

#[unsafe(no_mangle)]
pub fn offsets() -> [usize; 12] {
    [
        std::mem::offset_of!(State, 0),
        std::mem::offset_of!(State, 1),
        std::mem::offset_of!(State, 2),
        std::mem::offset_of!(State, 3),
        std::mem::offset_of!(State, 4),
        std::mem::offset_of!(State, 5),
        std::mem::offset_of!(State, 6),
        std::mem::offset_of!(State, 7),
        std::mem::offset_of!(State, 8),
        std::mem::offset_of!(State, 9),
        std::mem::offset_of!(State, 10),
        std::mem::offset_of!(State, 11),
    ]
}
