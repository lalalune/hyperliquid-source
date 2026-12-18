#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{hint::black_box, num::NonZeroI64, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Row([u64; 6], Pair, [u64; 2]);
struct Pair(Map<u64, [u64; 2]>, std::collections::VecDeque<[u64; 4]>);

type Side = Map<NonZeroI64, Row>;
#[repr(C)]
struct State([Side; 2]);
use std::hash::{BuildHasherDefault, DefaultHasher};
type Seq<K, V> = indexmap::IndexMap<K, V, BuildHasherDefault<DefaultHasher>>;
type User = [u8; 20];
struct Tracker(Seq<u64, [u8; 16]>, indexmap::IndexMap<[u8; 16], u64>);
#[repr(u32)]
enum Flag {
    A,
    B,
}
#[repr(C)]
struct Order(
    Flag,
    [u32; 19],
    std::cell::UnsafeCell<Vec<u64>>,
    [u64; 2],
    std::cell::UnsafeCell<Option<Vec<[u64; 4]>>>,
    [u64; 16],
);
enum Slot {
    Empty(usize),
    Live(Order),
}
struct Slab(Vec<Slot>, usize, usize);
struct UserState(
    std::collections::BTreeMap<u64, u64>,
    Vec<u64>,
    u64,
    Map<u64, OrderVal>,
);
struct OrderVal(Vec<u64>, Option<Vec<[u64; 4]>>, [u64; 21]);
struct Outer(
    State,
    Seq<u64, u64>,
    indexmap::IndexMap<User, Tracker>,
    Slab,
    Map<User, UserState>,
    [u64; 2],
);
use std::mem::{offset_of, size_of};
#[unsafe(no_mangle)]
pub static LAYOUT: [usize; 10] = [
    offset_of!(Outer, 0),
    offset_of!(Outer, 1),
    offset_of!(Outer, 2),
    offset_of!(Outer, 3) + offset_of!(Slab, 0),
    offset_of!(Outer, 4),
    size_of::<Slot>(),
    size_of::<UserState>(),
    size_of::<Tracker>(),
    size_of::<Outer>(),
    size_of::<OrderVal>(),
];
fn main() {
    black_box(drop_in_place::<Outer> as *const ());
    black_box(drop_in_place::<State> as *const ());
    black_box(drop_in_place::<Tracker> as *const ());
    black_box(drop_in_place::<UserState> as *const ());
}
