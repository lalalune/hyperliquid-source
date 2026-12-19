//! Node 115 drop glue for Option<(Head, Multi)> with a 168-byte row vector (0x2c82830, 0x2a93cb0).
//! Field types are layout-equivalent representatives: the head stands for the 176-byte value whose drop
//! is out of line at 0x2c9a120 / 0x2ab4880, and the tail for the row-vector enum dropped by 0x2ca2eb0 / 0x2abefc0.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 176-byte head; its first word is a Vec capacity, which carries the niche of the outer Option.
#[repr(C)]
pub struct Head176 {
    pub v: ManuallyDrop<Vec<u8>>,
    pub pad: [u64; 19],
}
impl Drop for Head176 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unreachable");
        }
        black_box(self);
    }
}

/// 168-byte row: a byte vector at +0x10 and an optional byte vector at +0x78.
#[repr(C)]
pub struct Row168 {
    pub pad0: [u64; 2],
    pub v: Vec<u8>,
    pub pad1: [u64; 10],
    pub o: Option<String>,
    pub pad2: [u64; 3],
}

/// Capacity-niche enum: rows, or one of two empty states.
pub enum Rows {
    Data(Vec<Row168>),
    Empty1,
    Empty2,
}

pub struct Inner {
    pub head: Head176,
    pub tail: Rows,
}

fn main() {
    black_box(drop_in_place::<Option<Inner>> as *const ());
    black_box(drop_in_place::<Rows> as *const ());
}
