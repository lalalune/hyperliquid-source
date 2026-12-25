#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::IntoIter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Block<const N: usize>(std::mem::ManuallyDrop<VecDeque<M<u64, Vec<u64>>>>, [u64; N]);
impl<const N: usize> Drop for Block<N> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: this is the only drop of the wrapped queue.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
use indexmap::IndexMap;
type A = [u8; 20];
type U = M<A, BTreeSet<[u64; 2]>>;
type V = M<A, Block<19>>;
type S = M<A, u64>;
#[repr(u64)]
enum Tag {
    First,
    Second,
}
#[repr(C)]
struct Ctx(Tag, [u64; 15]);
#[repr(C)]
struct Wide<const N: usize>(
    Tag,
    std::mem::ManuallyDrop<VecDeque<M<u64, Vec<u64>>>>,
    [u64; N],
);
impl<const N: usize> Drop for Wide<N> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: only this destructor drops the wrapped queue.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.1) }
    }
}

struct Misc(S, [u64; 4]);
pub struct State(
    Ctx,
    Vec<Block<158>>,
    Wide<185>,
    Block<46>,
    IndexMap<A, [u64; 8]>,
    u8,
    bool,
    U,
    Wide<37>,
    BTreeSet<A>,
    (std::num::NonZeroU64, [u64; 31]),
    IndexMap<A, [u64; 25]>,
    V,
    bool,
    u64,
    Misc,
);
const _: () = assert!(size_of::<State>() == 0xba0);
macro_rules! export {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
export!(probe, State);
#[cfg(extra)]
export!(one, std::collections::btree_set::IntoIter<A>);
#[cfg(extra)]
export!(two, IntoIter<A,u64>);

#[unsafe(no_mangle)]
pub fn offsets() -> [usize; 16] {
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
        std::mem::offset_of!(State, 12),
        std::mem::offset_of!(State, 13),
        std::mem::offset_of!(State, 14),
        std::mem::offset_of!(State, 15),
    ]
}
