// SPDX-License-Identifier: MIT
//! Layout model of the drop glue at node 115 0x29eed20 (65 B). Field meaning unknown: only the two Arc
//! fields need dropping. The Arc at +0x130 holds a 0x800-byte value without drop glue (node drop_slow
//! 0x5be3ec0 frees 0x810 bytes); the Arc at +0x208 is released by drop_slow 0x5bd46e0. Built as one
//! codegen unit: then LLVM infers that the first drop_slow cannot unwind and no landing pad remains.
use std::sync::Arc;

pub struct Payload { pub words: [u64; 256] }
pub struct Spec { pub words: [u64; 40] }

#[repr(C)]
pub struct Holder {
    pub head: [u64; 38],
    pub payload: Arc<Payload>,
    pub middle: [u64; 26],
    pub spec: Arc<Spec>,
    pub tail: [u64; 4],
}

#[inline(never)]
pub fn drop_holder(h: *mut Holder) {
    unsafe { core::ptr::drop_in_place(h) }
}

pub fn call() -> usize {
    drop_holder as usize
}
