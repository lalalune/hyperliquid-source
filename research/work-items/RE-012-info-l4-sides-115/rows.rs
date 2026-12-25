// SPDX-License-Identifier: MIT
//! Independent projection of L4 two-side ownership, Linux node #115.
#![allow(dead_code)]
include!("row.rs");

type Entry = ([u8; 20], (Row, Option<u32>));
type Sides = [Vec<Entry>; 2];

const _: () = {
    assert!(size_of::<Row>() == 168 && size_of::<Entry>() == 200);
    assert!(std::mem::offset_of!(Entry, 1) == 24);
    assert!(size_of::<Sides>() == 48);
};

#[unsafe(no_mangle)]
pub fn sides() -> unsafe fn(*mut Sides) {
    std::ptr::drop_in_place
}

#[unsafe(no_mangle)]
pub fn side() -> unsafe fn(*mut Vec<Entry>) {
    std::ptr::drop_in_place
}

#[unsafe(no_mangle)]
pub fn item() -> unsafe fn(*mut Row) {
    std::ptr::drop_in_place
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
