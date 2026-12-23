// SPDX-License-Identifier: MIT
// Layout hypotheses for the duplicate-discard path at 0x1d0803c.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

use l1_map::L1Map;
use std::{collections::{BTreeMap,BTreeSet}, hint::black_box, mem::{size_of,offset_of}};

#[repr(C)]
struct Buffers<const N: usize, const T: usize> {
    fixed: [u64; N],
    ids: Vec<u64>,
    middle: [u64; 2],
    hashes: Option<Vec<[u64; 4]>>,
    suffix: [u64; T],
}

#[repr(u32)]
enum Item {
    First(Buffers<5, 13>),
    Second(Buffers<5, 13>),
    Third(Buffers<6, 12>),
}

#[repr(C)]
struct Head(Vec<u64>, u64);

struct Row {
    set: BTreeSet<u64>,
    vector: Head,
    nested: L1Map<u64,Item>,
}

type Key = [u8;20];
const _: () = {
    assert!(size_of::<Item>() == 216);
    assert!(size_of::<(u64, Item)>() == 224);
    assert!(size_of::<Row>() == 88);
    assert!(size_of::<(Key, Row)>() == 112);
    assert!(offset_of!(Row, vector)==0);
    assert!(offset_of!(Row, set)==64);
    assert!(offset_of!(Row, nested)==32);
    assert!(offset_of!((Key, Row),1)==24);
};

#[inline(never)]
fn consume(m: BTreeMap<u64, Item>) {
    for row in m { black_box(row); }
}

fn main() {
    black_box(L1Map::<Key, Row>::insert as *const ());
    consume(black_box(Default::default()));
}
