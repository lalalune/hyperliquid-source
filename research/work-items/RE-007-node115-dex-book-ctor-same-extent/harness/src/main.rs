use std::collections::{HashMap, VecDeque};
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;
#[repr(C)]
pub struct Index(IndexMap<u64, u64, FxBuildHasher>);
// 136-byte owning row projection, payload fields unknown.
#[repr(C)]
pub struct Row(Vec<u64>, [u64; 14]);
pub type Sides = [VecDeque<Row>; 2];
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
pub mod b { use super::*;
pub fn empty() -> Index {
    Index(IndexMap::with_hasher(FxBuildHasher))
}
#[unsafe(no_mangle)]
pub fn book(a: usize, b: usize) -> Book {
    let sides = [VecDeque::new(), VecDeque::new()];
    Book(
        empty(),
        Vec::new(),
        HashMap::new(),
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

}
pub mod c { use super::*;
#[unsafe(no_mangle)] pub fn co1() -> HashMap<u32,u64> { HashMap::new() }
#[unsafe(no_mangle)] pub fn co2() -> HashMap<u64,u64> { HashMap::new() }
#[unsafe(no_mangle)] pub fn co3() -> HashMap<u8,u64> { HashMap::new() }
#[unsafe(no_mangle)] pub fn co4() -> std::collections::HashSet<u64> { Default::default() }
#[unsafe(no_mangle)] pub fn co5() -> std::collections::HashSet<u32> { Default::default() }
#[unsafe(no_mangle)] pub fn ds1(s: Box<Sides>) { drop(s) }
#[unsafe(no_mangle)] pub fn ds2(s: Vec<Sides>) { drop(s) }
#[unsafe(no_mangle)] pub fn ds3(s: Option<Sides>, t: Option<Sides>) { drop(t); drop(s) }


}
fn main() { let v = std::hint::black_box(b::book(std::hint::black_box(1), 2)); drop(v); }
