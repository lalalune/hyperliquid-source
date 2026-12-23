// SPDX-License-Identifier: MIT
//! Compile only. Ownership projection for the ABCI greeting result cleanup.
//! Allocator ABI adapted from RE-012-i3911-decode-cleanups/probe.rs.
//! Layout follows RE-012-node115-node-runtime-rejection-task, connections.rs.
#[path = "../../../src/bincode-fork/src/error.rs"]
pub mod error;

use error::DecodeError;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;

struct SizedAlloc;
extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.size() >= l.align() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for SizedAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_mallocx(l.size(), flags(l))
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(l))
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

// Only the row sizes and ownership are modeled here.
type Tree = BTreeMap<u64, [u64; 11]>;
pub enum Rows {
    Small(VecDeque<[u64; 12]>),
    Tree(Tree),
}
pub struct Pair(pub Rows, pub Rows);
pub enum Payload {
    Arrays(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Tables(Pair),
    Fixed(Box<[u64; 774]>),
}
pub enum Greeting {
    State(Vec<u8>, Payload, [u64; 9]),
    Heights([u64; 3]),
    Kind2,
    Kind3,
    Kind4,
    #[cfg(not(fewer_variants))]
    Kind5,
}
type Decoded = Result<Greeting, DecodeError>;
const _: () = assert!(size_of::<Decoded>() == 160 && size_of::<Rows>() == 32);
use std::mem::size_of;

// Additional users affect inlining of the shared destructors.
#[no_mangle]
pub static DROP_PAIR: unsafe fn(*mut Pair) = drop_in_place;
#[cfg(not(no_tree_root))]
#[no_mangle]
pub static DROP_TREE: unsafe fn(*mut Tree) = drop_in_place;

/// # Safety
/// The pointer must allow exactly one drop of a live I/O error.
#[no_mangle]
pub unsafe fn io(p: *mut std::io::Error) {
    drop_in_place(p)
}

/// # Safety
/// The pointer must allow exactly one drop of a live decoded result.
#[no_mangle]
pub unsafe fn release(r: *mut Decoded) {
    drop_in_place(r)
}
