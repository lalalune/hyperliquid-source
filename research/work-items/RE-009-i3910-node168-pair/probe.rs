//! RE-009 #3910. Compile the record and an element-only cleanup of its vector.
#![deny(unsafe_op_in_unsafe_fn)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

pub mod snapshot;
use snapshot::Record;
use std::{hint::black_box, ptr::drop_in_place};

const _: () = assert!(size_of::<Record>() == 168);

/// # Safety
/// The caller must ensure the elements are never accessed or dropped again.
#[inline(never)]
unsafe fn drop_elements(records: &mut Vec<Record>) {
    // SAFETY: The caller owns the live elements and prevents a second drop.
    unsafe { drop_in_place(records.as_mut_slice()) }
}

fn main() {
    black_box(drop_in_place::<Record> as unsafe fn(*mut Record));
    black_box(drop_in_place::<[Record]> as unsafe fn(*mut [Record]));
    black_box(drop_elements as unsafe fn(&mut Vec<Record>));
}
