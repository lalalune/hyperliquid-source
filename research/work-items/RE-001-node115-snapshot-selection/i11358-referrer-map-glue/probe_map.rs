// MIT. Layout witness based on RE-001-node115-snapshot-row-drops.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

enum Bucket {
    Flat(VecDeque<(u64, [u64; 3])>),
    Tree(BTreeMap<u64, [u64; 3]>),
}

#[repr(C)]
struct Row(Bucket, [u64; 7]);

enum Choice {
    First,
    Second,
    Full(String, Vec<Row>, u64),
}

const _: () = {
    assert!(size_of::<Row>() == 88);
    assert!(size_of::<Choice>() == 56);
};

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Choice> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<[u8; 20], Choice>> as *const ());
}
