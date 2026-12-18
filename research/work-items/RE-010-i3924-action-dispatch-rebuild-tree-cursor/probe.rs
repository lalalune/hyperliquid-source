// SPDX-License-Identifier: MIT
// Independent normal-path reconstruction from node #115 native instructions.
#![allow(unsafe_op_in_unsafe_fn)]
use core::{mem::MaybeUninit, ptr};
#[repr(C)]
pub struct Pair { pub key: *const u8, pub value: MaybeUninit<*const u8> }
unsafe extern "C" {
    static BAD_TAG: u8;
    static MISSING_PARENT: u8;
    fn tree_invariant_failed(location: *const u8) -> !;
}
unsafe fn word(node: *const u8, offset: usize) -> usize { node.add(offset).cast::<usize>().read() }
unsafe fn half(node: *const u8, offset: usize) -> usize { node.add(offset).cast::<u16>().read() as usize }
// Nine-word native iterator: forward cursor, reverse cursor, remaining count.
// Only forward words 0..4 and count word 8 are accessed; reverse cursor preserved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn next_tree(iter: *mut usize) -> Pair {
    let remaining = iter.add(8).read();
    if remaining == 0 { return Pair {key: ptr::null(), value: MaybeUninit::uninit()}; }
    iter.add(8).write(remaining-1);
    if iter.cast::<u32>().read() != 1 { tree_invariant_failed(&raw const BAD_TAG); }
    let mut node = iter.add(1).read() as *const u8;
    let mut height;
    let mut index;
    if node.is_null() {
        node = iter.add(2).read() as *const u8;
        height = iter.add(3).read();
        while height != 0 { node = word(node,0x1f0) as *const u8; height -= 1; }
        iter.write(1);
        iter.add(1).write(node as usize);
        iter.add(2).write(0);
        iter.add(3).write(0);
        index = 0;
    } else {
        height = iter.add(2).read();
        index = iter.add(3).read();
    }
    while index >= half(node,0x1ee) {
        let parent = word(node,0) as *const u8;
        if parent.is_null() { tree_invariant_failed(&raw const MISSING_PARENT); }
        height += 1;
        index = half(node,0x1ec);
        node = parent;
    }
    let key = node.add(0x110 + 20*index);
    let value = node.add(8 + 24*index);
    let mut next = node;
    let next_index;
    if height == 0 { next_index = index+1; }
    else {
        next = word(node,0x1f0 + 8*(index+1)) as *const u8;
        height -= 1;
        while height != 0 { next = word(next,0x1f0) as *const u8; height -= 1; }
        next_index = 0;
    }
    iter.add(1).write(next as usize);
    iter.add(2).write(0);
    iter.add(3).write(next_index);
    Pair { key, value: MaybeUninit::new(value) }
}
