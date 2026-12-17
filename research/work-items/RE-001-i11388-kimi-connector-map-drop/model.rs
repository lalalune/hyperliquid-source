// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::{
    alloc::{GlobalAlloc, Layout},
    collections::BTreeMap,
    net::SocketAddr,
};

struct Alloc;
unsafe extern "C" {
    fn release(p: *mut u8, n: usize, flags: usize);
    fn allocate(n: usize) -> *mut u8;
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocate(layout.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        release(p, layout.size(), 0)
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;

const _: () = {
    assert!(std::mem::size_of::<BTreeMap<String, SocketAddr>>() == 24);
    assert!(std::mem::size_of::<Option<BTreeMap<String, SocketAddr>>>() == 32);
    assert!(std::mem::size_of::<String>() == 24);
    assert!(std::mem::size_of::<SocketAddr>() == 32);
};

#[no_mangle]
pub fn destroy(value: &mut BTreeMap<String, SocketAddr>) {
    // SAFETY: the caller supplies a valid, uniquely borrowed map; this is
    // the drop glue boundary observed at the connector Config payload.
    unsafe { std::ptr::drop_in_place(value) }
}

fn main() {
    std::hint::black_box(destroy as fn(&mut BTreeMap<String, SocketAddr>));
}
