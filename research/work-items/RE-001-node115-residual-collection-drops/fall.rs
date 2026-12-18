#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
use std::ptr::drop_in_place;
enum E {
    Marker(std::io::Error),
    Data(std::io::Error),
    Mismatch(u8),
    Range,
    Length(u32),
    Text(String),
    Syntax(String),
    Utf8(std::str::Utf8Error),
    Depth,
}
use std::collections::{BTreeMap, VecDeque};
enum Hybrid<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
type Votes = Hybrid<[u8; 20], [u64; 9]>;
#[repr(C)]
struct Small(u64, Votes, Votes, [u8; 32]);
type Levels = Hybrid<u64, (Vec<u64>, [u64; 13])>;
#[repr(C)]
struct Large(
    Vec<[u64; 3]>,
    [u64; 13],
    Vec<Big>,
    [u64; 2],
    Levels,
    Levels,
    Hybrid<[u8; 20], (Vec<u64>, [u64; 8])>,
    [u64; 3],
);
#[repr(u32)]
enum Big {
    C = 2,
    A(Pair) = 0,
}
#[repr(C)]
struct Pair(
    [u64; 9],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
    [u64; 16],
);
const _: () = assert!(size_of::<Small>() == 104 && size_of::<Large>() == 288);
fn main() {
    std::hint::black_box((
        drop_in_place::<Result<Vec<Small>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Vec<Large>, E>> as unsafe fn(*mut _),
        drop_in_place::<Small> as unsafe fn(*mut _),
        drop_in_place::<Large> as unsafe fn(*mut _),
        drop_in_place::<Votes> as unsafe fn(*mut _),
        drop_in_place::<std::io::Error> as unsafe fn(*mut _),
    ));
}
