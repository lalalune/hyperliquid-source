#![allow(dead_code)]
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
    num::NonZeroI64,
    ptr::drop_in_place,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
struct Row([u64; 6], Map<[u64; 2], usize>, VecDeque<[u64; 4]>, [u64; 2]);
type Side = Map<NonZeroI64, Row>;
type User = [u8; 20];
type Fast<K, V> = indexmap::IndexMap<
    K,
    V,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
type Seq<K, V> = indexmap::IndexMap<K, V>;
struct Tracker(Fast<u64, [u8; 16]>, Seq<[u8; 16], u64>);
#[repr(C)]
struct Order(
    Option<usize>,
    [u64; 8],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
    [u64; 16],
);
enum Entry {
    Vacant(usize),
    Occupied(Order),
}
struct Slab(Vec<Entry>, usize, usize);
struct State(
    BTreeSet<usize>,
    VecDeque<u64>,
    Map<u64, (Vec<u64>, [u64; 24])>,
);
struct Book(
    [Side; 2],
    Fast<u64, usize>,
    Seq<User, Tracker>,
    Slab,
    u32,
    Map<User, State>,
    Option<NonZeroI64>,
    u64,
);
const _: [(); 272] = [(); size_of::<Entry>()];
const _: [(); 288] = [(); size_of::<Book>()];
const _: [(); 168] = [(); std::mem::offset_of!(Book, 0)];
fn keep<T>() {
    black_box(drop_in_place::<T> as *const ());
}
fn main() {
    keep::<Book>();
    {
        keep::<[Side; 2]>();
        keep::<Tracker>();
    }
}
