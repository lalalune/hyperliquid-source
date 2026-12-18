//! Observer layout adapted from RE-001-node115-foundation-bucket-run/guardenv.rs (MIT).
use node115_base::l1_map::L1Map;
use rustc_hash::FxHashMap;
use std::{collections::BTreeSet, hint::black_box, sync::Arc};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(control))]
use std::mem::offset_of;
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
use std::{ptr::drop_in_place, time::Duration};
type Key = [u8; 20];
#[repr(C)]
pub struct Subscriber(pub tx::Sender, pub u64);
#[repr(C)]
pub struct Subs(pub L1Map<Key, Subscriber>, pub BTreeSet<Key>, pub u64);
#[repr(C)]
pub struct Routes(
    pub L1Map<Key, u32>,
    pub BTreeSet<Key>,
    pub BTreeSet<Key>,
    pub BTreeSet<[u32; 5]>,
    pub u64,
);
use node115_base::daily_liner::DailyLiner as Writer;
#[repr(C, align(8))]
pub struct Mode(pub bool, pub u32);
#[repr(C)]
pub struct Block(pub u64, pub UnsafeCell<Writer>, #[cfg(control)] pub u64);
pub struct State {
    pub table: (FxHashMap<[u64; 3], [u64; 3]>, [u64; 3]),
    pub writer: Block,
    pub mode: Mode,
    pub time: Duration,
}
pub struct Shared<T> {
    pub gap: u64,
    pub data: UnsafeCell<T>,
    pub name: String,
    pub lock: up::Registered,
    pub a: Tail,
    pub b: Tail,
    pub state: Option<State>,
}
#[repr(C)]
pub struct Root<T>(pub [u64; 2], pub Shared<T>);
#[inline(never)]
fn walk<T>(s: BTreeSet<T>, f: fn(T)) {
    for v in s {
        f(v)
    }
}
fn main() {
    black_box(drop_in_place::<std::collections::btree_map::IntoIter<Key, Subscriber>> as *const ());
    black_box(std::collections::btree_map::IntoIter::<Key, u32>::next as *const ());
    black_box(walk::<Key> as *const ());
    black_box(tx::pair as *const ());
    black_box(tx::is_closed as *const ());
    black_box(drop_in_place::<Tail> as *const ());
    black_box(drop_in_place::<Option<State>> as *const ());
    black_box(drop_in_place::<Writer> as *const ());
    black_box(drop_in_place::<Arc<Root<Subs>>> as *const ());
    black_box(drop_in_place::<Arc<Root<Routes>>> as *const ());
}

#[cfg(not(control))]
const _: () = {
    assert!(size_of::<Writer>() == 0xb0);
    assert!(size_of::<Option<State>>() == 0x108);
    assert!(offset_of!(State, writer) == 0 && offset_of!(Block, 1) == 8);
    assert!(offset_of!(State, table) == 0xb8 && offset_of!(State, time) == 0xf8);
    assert!(size_of::<(Key, Subscriber)>() == 40 && size_of::<(Key, u32)>() == 24);
    assert!(offset_of!(Shared<Subs>, name) == 0);
    assert!(offset_of!(Shared<Subs>, state) == 0x18);
    assert!(offset_of!(Shared<Subs>, lock) == 0x120);
    assert!(offset_of!(Shared<Subs>, a) == 0x148 && offset_of!(Shared<Subs>, b) == 0x3f0);
    assert!(offset_of!(Shared<Subs>, data) == 0x6a0);
    assert!(offset_of!(Shared<Routes>, data) == 0x6a0);
    assert!(size_of::<Root<Subs>>() == 0x6f0 && size_of::<Root<Routes>>() == 0x720);
};
