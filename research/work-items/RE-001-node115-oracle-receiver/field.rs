#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
struct Item(M<[u8; 20], [u64; 3]>, [u64; 3]);
type Key = [u64; 2];
type Big = BTreeMap<Key, Item>;
// Keep the call to the tree destructor outlined as at ELF VA 0x44e21ac.
#[repr(transparent)]
struct Collection(std::mem::ManuallyDrop<Big>);
impl Drop for Collection {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: this is the only drop of this field. No post-drop access.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
enum A {
    Small(VecDeque<(Key, Item)>),
    Large(Collection),
}
type B = M<[u8; 20], [u32; 3]>;
type C = M<u64, [u64; 6]>;
type D = M<u64, [u64; 5]>;
type E = M<u64, u64>;
#[repr(C)]
struct Pair(M<[u64; 2], [u64; 5]>, [u64; 3]);
#[repr(C)]
struct Group(A, B, Pair, D);
#[repr(C)]
struct Section(C, [u64; 4]);
#[repr(C)]
pub struct State(Vec<[u64; 12]>, Group, Section, C, E, E, E, D, [u64; 4]);
const _: () = assert!(size_of::<State>() == 432);
macro_rules! export {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
export!(probe, State);
mod iter {
    use super::*;
    use std::collections::btree_map::IntoIter;
    export!(i1,IntoIter<[u64;2],Item>);
    export!(i2,IntoIter<[u8;20],[u64;3]>);
    export!(i3,IntoIter<[u8;20],[u32;3]>);
    export!(i4,IntoIter<[u64;2],[u64;5]>);
    export!(i5,IntoIter<u64,[u64;5]>);
    export!(i6,IntoIter<u64,[u64;6]>);
    export!(i7,IntoIter<u64,u64>);
}
