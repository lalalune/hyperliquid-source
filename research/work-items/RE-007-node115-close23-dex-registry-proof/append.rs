#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::{HashMap, VecDeque};

// Layout projection from RE-001-core-adapters-38ed080.
struct Level {
    first: Option<usize>,
    last: Option<usize>,
    priority: L1Map<(u64, u32), usize>,
    queue: VecDeque<[u64; 4]>,
    zero: Option<usize>,
    summary: [u64; 2],
}

struct Half(L1Map<u64, Level>);
#[repr(C)]
// Empty index projection from RE-007-node115-m-dex-registry-a.
pub struct Index(Vec<[u64; 3]>, HashMap<u32, u32, ()>);
type Sides = [Half; 2];
#[repr(C)]
pub struct Book(
    Index,
    Vec<[u64; 3]>,
    HashMap<u32, u32>,
    Vec<u64>,
    [usize; 2],
    Sides,
    VecDeque<u64>,
    usize,
    usize,
    usize,
);
fn empty() -> Index {
    Index(Vec::new(), HashMap::with_hasher(()))
}
#[inline(never)]
fn book(a: usize, b: usize) -> Book {
    let sides = [Half(L1Map::default()), Half(L1Map::default())];
    let first = empty();
    let next = Vec::new();
    let map = HashMap::new();
    Book(
        first,
        next,
        map,
        Vec::new(),
        [0, 0],
        sides,
        VecDeque::new(),
        b,
        a,
        0,
    )
}
const _: () = assert!(size_of::<(u64, Level)>() == 136);
const _: () = assert!(size_of::<Book>() == 0x120);
#[unsafe(no_mangle)]
pub fn push(v: &mut Vec<Book>, a: usize, b: usize) {
    v.push(book(a, b))
}
