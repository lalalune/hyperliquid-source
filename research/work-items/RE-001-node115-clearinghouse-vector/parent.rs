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
#[repr(C)]
pub struct Item {
    head: String,
    inner: M<u64, [u64; 4]>,
    suffix: u64,
}
pub struct Meta {
    labels: Vec<(String, u64)>,
    x: u64,
    items: M<u64, Item>,
    y: u64,
    last: String,
}
pub struct State(
    Meta,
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
export!(outer, IntoIter<u64, Item>);
export!(inner, IntoIter<u64,[u64;4]>);
export!(decode, Result<Vec<State>, serde_json::Error>);
#[cfg(io)]
export!(io_drop, std::io::Error);
#[cfg(not(io))]
export!(opt_drop, Option<std::io::Error>);

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, 0) == 0);
    assert!(offset_of!(Meta, labels) == 0);
    assert!(offset_of!(Meta, items) == 48);
    assert!(offset_of!(Meta, last) == 24);
    assert!(offset_of!(State, 1) == 96);
    assert!(offset_of!(State, 2) == 328);
    assert!(offset_of!(State, 8) == 760);
    assert!(offset_of!(State, 9) == 1224);
    assert!(offset_of!(State, 10) == 792);
    assert!(offset_of!(State, 15) == 824);
    assert!(offset_of!(State, 16) == 856);
    assert!(offset_of!(State, 17) == 888);
};
