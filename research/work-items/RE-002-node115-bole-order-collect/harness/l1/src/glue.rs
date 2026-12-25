#![forbid(unsafe_code)]
//! List append.

use std::collections::LinkedList;
use std::hint::black_box;

/// Target 0x4545a30 (152 B).
#[inline(never)]
pub fn append_4545a30(list: &mut LinkedList<Vec<[u64; 6]>>, part: Vec<[u64; 6]>) {
    list.push_back(part);
}

#[inline(never)]
pub fn anchor() {
    black_box(append_4545a30 as fn(&mut LinkedList<Vec<[u64; 6]>>, Vec<[u64; 6]>));
}
