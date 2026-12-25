//! Drop glue of a two-sided book (0x26a8e10 and 0x26b6d70). Compiled only, never linked or run.
//! Names are inferred. The types are layout stand-ins: README.md lists what #115 shows and what is chosen here.
use indexmap::IndexMap;
#[cfg(not(neg_plain_vectors))]
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{BuildHasherDefault, DefaultHasher, RandomState};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: jem_alloc::JemAlloc = jem_alloc::JemAlloc;

type Hasher = BuildHasherDefault<DefaultHasher>;

/// Sorted map in one of two forms. `T` is the row value in the tree form.
pub enum L1Map<K, V, T = V> {
    Rows(VecDeque<(K, V)>),
    Tree(BTreeMap<K, T>),
}

pub struct UserOrders {
    by_id: IndexMap<u64, [u64; 2], Hasher>,
    by_client_id: IndexMap<u64, [u64; 2], Hasher>,
    rest: [u64; 4],
}

pub struct Level {
    orders: L1Map<[u64; 2], u64>,
    more: Vec<[u64; 4]>,
    rest: [u64; 9],
}

/// Tree form of a level: 0x80 bytes with a drop too large to inline into the tree walk.
#[allow(dead_code)]
pub enum Part {
    A(Vec<u64>),
    B(Vec<[u64; 2]>),
    C(Vec<u32>),
    D(Vec<[u64; 4]>),
}
#[cfg(not(neg_small_leaf))]
pub struct TreeLevel {
    parts: [Part; 4],
}
#[cfg(neg_small_leaf)]
pub struct TreeLevel {
    list: Vec<u64>,
    rest: [u64; 13],
}

#[cfg(not(neg_plain_vectors))]
type Hidden<T> = Cell<T>;
#[cfg(neg_plain_vectors)]
type Hidden<T> = T;

#[allow(dead_code)]
#[repr(C)]
pub struct Order {
    mark: Option<u32>,
    head: [u64; 9],
    list: Hidden<Vec<u64>>,
    middle: [u64; 2],
    extra: Hidden<Option<Vec<[u64; 4]>>>,
    tail: [u64; 16],
}

#[allow(dead_code)]
pub enum Slot {
    Vacant(u64),
    Occupied(Order),
}

#[allow(dead_code)]
#[repr(C)]
pub struct Slab {
    entries: Vec<Slot>,
    len: usize,
    next: usize,
}

pub struct Wide {
    set: BTreeMap<u64, u64>,
    list: Vec<u64>,
    map: L1Map<u64, u64>,
    rest: u64,
}

type Side = L1Map<u64, Level, TreeLevel>;
type WideMap = L1Map<[u64; 3], Wide>;

pub struct Book {
    sides: [Side; 2],
    ids: IndexMap<u64, u64, Hasher>,
    users: IndexMap<u64, UserOrders, RandomState>,
    slots: Slab,
    wide: WideMap,
}

const _: () = assert!(size_of::<(u64, Level)>() == 0x88 && size_of::<TreeLevel>() == 0x80);
const _: () = assert!(size_of::<([u64; 3], Wide)>() == 0x70 && size_of::<Slot>() == 0x110);

/// Other users of the same drop functions, so that they stay functions of their own.
#[inline(never)]
fn books(value: Vec<Book>) {
    black_box(&value);
}

#[inline(never)]
fn book(value: Book) {
    black_box(&value);
}

#[inline(never)]
fn two_books(first: Option<Book>, second: Book) {
    black_box(&first);
    black_box(&second);
}

#[inline(never)]
fn side(value: Side) {
    black_box(&value);
}

#[inline(never)]
fn wide_maps(first: WideMap, second: WideMap) {
    black_box(&first);
    black_box(&second);
}

#[inline(never)]
fn indexes(first: IndexMap<u64, UserOrders, Hasher>, second: IndexMap<u64, u64, Hasher>) {
    black_box(&first);
    black_box(&second);
}

#[inline(never)]
fn trees(first: BTreeMap<u64, TreeLevel>, second: BTreeMap<[u64; 3], Wide>) {
    black_box(&first);
    black_box(&second);
}

#[inline(never)]
fn walk(levels: BTreeMap<u64, TreeLevel>, wide: BTreeMap<[u64; 3], Wide>) {
    for row in levels {
        black_box(&row);
    }
    for row in wide {
        black_box(&row);
    }
}

fn any<T>() -> T {
    black_box(None::<T>).unwrap()
}

fn main() {
    books(any());
    books(any());
    book(any());
    book(any());
    two_books(any(), any());
    two_books(any(), any());
    side(any());
    side(any());
    wide_maps(any(), any());
    wide_maps(any(), any());
    indexes(any(), any());
    indexes(any(), any());
    trees(any(), any());
    trees(any(), any());
    walk(any(), any());
    walk(any(), any());
}
