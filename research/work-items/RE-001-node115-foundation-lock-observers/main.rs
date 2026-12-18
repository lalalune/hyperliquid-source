//! Observer layout adapted from RE-001-node115-foundation-bucket-run/guardenv.rs (MIT).
use node115_base::l1_map::L1Map;
use rustc_hash::FxHashMap;
use std::{collections::BTreeSet, hint::black_box, mem::ManuallyDrop, sync::Arc};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Shared<T>(pub u64, pub T, pub up::Registered, pub Tail);
use std::cell::UnsafeCell;
pub struct Tail {
    pub pad: u64,
    pub local: UnsafeCell<Observer>,
    pub more: u64,
    pub table: UnsafeCell<FxHashMap<[u8; 20], Observer>>,
    pub other: u64,
    pub callback: Box<dyn Send>,
}
const _: () = {
    assert!(std::mem::offset_of!(Tail, callback) == 0);
    assert!(std::mem::offset_of!(Tail, local) == 24);
    assert!(std::mem::offset_of!(Tail, table) == 640);
};
#[repr(C)]
pub struct Prefix<T>(
    pub Vec<[u8; 32]>,
    pub u64,
    pub L1Map<[u8; 32], T>,
    pub [u64; 2],
);
#[repr(C)]
pub struct Other(pub [u64; 44], pub Vec<u8>);
#[repr(transparent)]
pub struct Owned<T>(ManuallyDrop<T>);
impl<T> Drop for Owned<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // Unique owner, no access after drop.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
type First = Owned<Prefix<Arc<Vec<u8>>>>;
type Second = Owned<Prefix<Other>>;
const _: () = {
    assert!(size_of::<Tail>() == 680);
    assert!(size_of::<First>() == 80 && size_of::<Second>() == 80);
    assert!(size_of::<Shared<First>>() == 808);
};
#[inline(never)]
fn walk(s: BTreeSet<[u8; 20]>, f: fn([u8; 20])) {
    for v in s {
        f(v)
    }
}
fn main() {
    black_box(walk as *const ());
    black_box(std::ptr::drop_in_place::<FxHashMap<[u8; 20], Observer>> as *const ());
    black_box(std::mem::offset_of!(Tail, callback));
    black_box(std::ptr::drop_in_place::<Observer> as *const ());
    black_box(std::ptr::drop_in_place::<Tail> as *const ());
    black_box(std::ptr::drop_in_place::<Arc<BTreeSet<[u8; 20]>>> as *const ());
    black_box(std::ptr::drop_in_place::<Arc<Shared<First>>> as *const ());
    black_box(std::ptr::drop_in_place::<Arc<Shared<Second>>> as *const ());
    black_box(std::ptr::drop_in_place::<Arc<Shared<FxHashMap<[u8; 32], u64>>>> as *const ());
}
#[repr(C)]
pub struct Data {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub q: std::collections::VecDeque<f64>,
    pub r: Vec<f64>,
    pub counts: [u64; 2],
    pub sum: f64,
    pub maximum: f64,
    pub first: Option<node115_base::daily_liner::DailyLiner>,
    pub second: Option<node115_base::daily_liner::DailyLiner>,
    pub other: [u64; 8],
}
#[repr(C)]
pub struct Observer {
    pub data: Data,
    pub limit: u64,
    pub tail: [u64; 4],
}
