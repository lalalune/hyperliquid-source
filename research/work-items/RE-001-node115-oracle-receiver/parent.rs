#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::IntoIter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Block<const N: usize>(std::mem::ManuallyDrop<M<u64, Vec<u64>>>, [u64; N]);
impl<const N: usize> Drop for Block<N> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: this is the only drop of the wrapped map.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
enum M<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type X = M<u32, [u64; 2]>;
type Y = M<u64, u64>;
pub struct State(
    Block<8>,
    Block<25>,
    Block<50>,
    u64,
    u64,
    u8,
    u64,
    u64,
    X,
    BTreeSet<u64>,
    Y,
    u8,
    [u32; 3],
    [u32; 3],
    u64,
    Y,
    Y,
    Block<34>,
    u64,
);
const _: () = assert!(size_of::<State>() == 1296);
macro_rules! export {
    ($id:ident,$ty:ty) => {
        #[unsafe(no_mangle)]
        pub(crate) fn $id() -> unsafe fn(*mut $ty) {
            std::ptr::drop_in_place::<$ty>
        }
    };
}
export!(probe, State);
export!(one,IntoIter<u32,[u64;2]>);
export!(two, std::collections::btree_set::IntoIter<u64>);
