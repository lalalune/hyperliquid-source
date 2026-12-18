// SPDX-License-Identifier: MIT
#![no_std]
use core::{mem::MaybeUninit, ptr};
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Capture { pub opaque: [u64; 4], pub low: u64, pub high: u64, pub direction: u8, pub tail: [u8; 7] }
#[repr(C)]
pub struct Frame { pub endpoint: u64, pub right: Capture, pub range: [u64; 2], pub left: Capture }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ResultRow { pub tag: u64, pub capacity: u64, pub pointer: u64, pub length: u64 }
unsafe extern "Rust" {
    fn split_join(out: *mut [ResultRow; 2], frame: *mut Frame);
    static RELEASE: unsafe fn(u64, u64, u64);
    static SUB_FAILURE: unsafe fn(*const u8) -> !;
    static ADD_FAILURE: unsafe fn(*const u8) -> !;
    static SUB_LOCATION: u8;
    static ADD_LOCATION: u8;
}
#[unsafe(no_mangle)]
pub unsafe fn fee_maximal(out: *mut ResultRow, range: &[u64; 3], capture: &Capture) -> *mut ResultRow {
    let distance = match capture.high.checked_sub(capture.low) {
        Some(v) => v,
        None => unsafe { SUB_FAILURE(&SUB_LOCATION) },
    };
    let middle = match capture.low.checked_add(distance >> 1) {
        Some(v) => v,
        None => unsafe { ADD_FAILURE(&ADD_LOCATION) },
    };
    let mut frame = MaybeUninit::<Frame>::uninit();
    let f = frame.as_mut_ptr();
    unsafe {
        ptr::addr_of_mut!((*f).endpoint).write(range[2]);
        ptr::addr_of_mut!((*f).right).write(Capture { low: middle, ..*capture });
        ptr::addr_of_mut!((*f).range).write([range[0], range[1]]);
        ptr::addr_of_mut!((*f).left.opaque).write(capture.opaque);
        ptr::addr_of_mut!((*f).left.low).write(capture.low);
        ptr::addr_of_mut!((*f).left.high).write(middle);
        ptr::addr_of_mut!((*f).left.direction).write(capture.direction);
    }
    let mut results = MaybeUninit::<[ResultRow; 2]>::uninit();
    unsafe { split_join(results.as_mut_ptr(), f) };
    let results = unsafe { results.assume_init() };
    let preferred = usize::from(capture.direction == 1);
    let selected = if results[preferred].tag == 2 { 1 - preferred } else { preferred };
    unsafe { out.write(results[selected]) };
    let discarded = &results[1 - selected];
    if discarded.tag as u32 != 2 && discarded.capacity != 0 {
        unsafe { RELEASE(discarded.pointer, discarded.capacity, 0) };
    }
    out
}
