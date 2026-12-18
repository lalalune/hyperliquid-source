#![allow(dead_code)]
use std::{collections::BTreeSet, hint::black_box as keep, ptr::drop_in_place as drop};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Row(String, String, [u64; 2], BTreeSet<u64>, BTreeSet<u64>);
#[repr(C)]
struct Entry(u64, Branch);
#[repr(u8)]
enum Branch {
    Leaf,
    Node(Vec<Entry>, u64),
}
#[repr(C)]
struct Outer(u64, Variant);
#[repr(u8)]
enum Variant {
    Empty,
    Many(Vec<Child>, u64),
    Other,
}
#[repr(transparent)]
struct Child(Entry);
const _: () = {
    assert!(size_of::<Entry>() == 48 && size_of::<Child>() == 48);
    assert!(size_of::<Row>() == 112 && std::mem::offset_of!(Row, 3) == 64);
    assert!(std::mem::offset_of!(Row, 4) == 88);
};
fn main() {
    keep(drop::<Vec<Entry>> as *const ());
    keep(drop::<Outer> as *const ());
    keep(drop::<Row> as *const ());
    keep(drop::<Vec<Row>> as *const ());
}
