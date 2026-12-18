// SPDX-License-Identifier: MIT
// Independently authored from #115 instructions; normal-return ABI model.
#![allow(unsafe_op_in_unsafe_fn)]
use core::ptr;
pub const NONE: usize = 1usize << 63;
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Owned { pub capacity: usize, pub data: *mut u8, pub len: usize }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair { pub key: *const u8, pub value: *const Owned }
unsafe extern "C" {
    fn remove_name(out: *mut Owned, map: *mut usize, key: *const u8);
    fn insert_name(out: *mut Owned, map: *mut usize, key: *const u8, value: *const Owned);
    fn next_tree(iter: *mut usize) -> Pair;
    fn compare_bytes(a: *const u8, b: *const u8, len: usize) -> i32;
    fn release_bytes(data: *mut u8, capacity: usize, third: usize);
}
#[inline(always)]
unsafe fn drop_optional(value: *const Owned) {
    let capacity = ptr::addr_of!((*value).capacity).read();
    if capacity != NONE && capacity != 0 {
        let data = ptr::addr_of!((*value).data).read();
        release_bytes(data, capacity, 0);
    }
}
// RDI=output, RSI=state, RDX=20-byte key, RCX=owned descriptor.
// Valid backing allocations/container invariants and non-unwinding helpers required.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn display_core(out: *mut u16, state: *mut u8, key: *const u8, input: *const Owned) -> *mut u16 {
    let name = input.read();
    let status;
    if name.len == 0 {
        let mut old = core::mem::MaybeUninit::<Owned>::uninit();
        remove_name(old.as_mut_ptr(), state.add(0x3f88).cast(), key);
        drop_optional(old.as_ptr());
        status = 0x1a2;
    } else if name.len > 20 { status = 0xe2; }
    else if name.len < 3 { status = 0xe3; }
    else {
        let map = state.add(0x3f88).cast::<usize>();
        let capacity = map.read();
        let base = map.add(1).read();
        let head = map.add(2).read();
        let count = map.add(3).read();
        let duplicate;
        if capacity == NONE {
            let present = usize::from(base != 0);
            let mut iter = [present, 0, base, head, present, 0, base, head, if base != 0 {count} else {0}];
            duplicate = loop {
                let pair = next_tree(iter.as_mut_ptr());
                if pair.key.is_null() { break false; }
                let value = pair.value;
                if (*value).len == name.len && compare_bytes((*value).data, name.data, name.len) == 0 { break true; }
            };
        } else {
            // Native subtract/cmov sequence reduces head by capacity at most once.
            let start = if count == 0 {0} else {head - if head >= capacity {capacity} else {0}};
            let first = if count == 0 {0} else {count.min(capacity - start)};
            let second = count - first;
            let mut found = false;
            'scan: for (begin, length) in [(start, first), (0, second)] {
                for index in begin..begin + length {
                    let value = (base as *const u8).add(index * 48 + 24).cast::<Owned>();
                    if (*value).len == name.len && compare_bytes((*value).data, name.data, name.len) == 0 { found = true; break 'scan; }
                }
            }
            duplicate = found;
        }
        if duplicate { status = 0xe4; }
        else {
            let mut key_copy = [0u8;20];
            ptr::copy_nonoverlapping(key, key_copy.as_mut_ptr(), 20);
            let mut old = core::mem::MaybeUninit::<Owned>::uninit();
            insert_name(old.as_mut_ptr(), map, key_copy.as_ptr(), &name);
            drop_optional(old.as_ptr());
            out.write(0x1a2);
            return out; // input allocation transferred; descriptor is not cleared
        }
    }
    out.write(status);
    if name.capacity != 0 { release_bytes(name.data, name.capacity, 0); }
    out
}
