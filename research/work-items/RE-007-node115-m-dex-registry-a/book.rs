use std::collections::{HashMap, VecDeque};
#[repr(C)]
pub struct Index(Vec<[u64; 3]>, HashMap<u32, u32, ()>);
// 136-byte owning row projection, payload fields unknown.
#[repr(C)]
struct Row(Vec<u64>, [u64; 14]);
type Sides = [VecDeque<Row>; 2];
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
#[unsafe(no_mangle)]
pub fn book(a: usize, b: usize) -> Book {
    let sides = [VecDeque::new(), VecDeque::new()];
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
const _: () = assert!(size_of::<Book>() == 0x120);
fn main() {}
