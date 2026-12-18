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
fn main() {
    std::hint::black_box((
        drop_in_place::<Result<Hybrid<[u8; 20], u64>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u32; 5], [u64; 4]>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u64; 1], [u8; 1]>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u32; 0], [u64; 7]>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u8; 20], (u64, Option<bool>)>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u64; 1], [u64; 11]>, E>> as unsafe fn(*mut _),
        drop_in_place::<Result<Hybrid<[u8; 32], bool>, E>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u8; 20], u64>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u32; 5], [u64; 4]>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u64; 1], [u8; 1]>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u32; 0], [u64; 7]>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u8; 20], (u64, Option<bool>)>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u64; 1], [u64; 11]>> as unsafe fn(*mut _),
        drop_in_place::<BTreeMap<[u8; 32], bool>> as unsafe fn(*mut _),
        drop_in_place::<std::io::Error> as unsafe fn(*mut _),
    ));
}
