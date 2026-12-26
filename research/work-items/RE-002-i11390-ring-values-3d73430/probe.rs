// SPDX-License-Identifier: MIT
//! Linux #115 array-backed and tree-backed owning iteration. Compile only.
#![allow(dead_code)]

use std::collections::{btree_map, vec_deque, BTreeMap};

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

pub type Id = [u8; 20];
pub struct Info(u64, u64, Id);

#[repr(C)]
pub struct Row {
    v: Vec<[u64; 9]>,
    count: i64,
    info: Option<Info>,
}

pub enum Rows<K, V> {
    Tree(btree_map::IntoIter<K, V>),
    Ring(vec_deque::IntoIter<(K, V)>),
}

impl<K, V> Iterator for Rows<K, V> {
    type Item = (K, V);

    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Ring(q) => q.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(q) => q.size_hint(),
            Self::Tree(t) => t.size_hint(),
        }
    }
}

const _: () = {
    assert!(size_of::<Row>() == 80);
    assert!(std::mem::offset_of!(Row, info) == 32);
    assert!(size_of::<(Id, Row)>() == 104);
    assert!(size_of::<Rows<Id, Row>>() == 72);
};

#[no_mangle]
pub fn collect_rows(it: Rows<Id, Row>) -> Vec<Row> {
    it.map(|(_, v)| v).collect()
}

// Keep both destruction paths independently addressable in this build.
#[no_mangle]
pub fn drop_deque() -> unsafe fn(*mut vec_deque::IntoIter<(Id, Row)>) {
    std::ptr::drop_in_place
}

#[no_mangle]
pub fn own() -> unsafe fn(*mut BTreeMap<Id, Row>) {
    std::ptr::drop_in_place
}
