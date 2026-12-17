// SPDX-License-Identifier: MIT
#![no_std]
#![feature(thread_local)]
use core::{mem::MaybeUninit, ptr};
#[repr(C)]
pub struct Capture { pub words: [MaybeUninit<u64>; 17] }
#[repr(C)]
struct Queued { registry_queue: *mut u8, capture: Capture }
unsafe extern "Rust" {
    #[thread_local]
    static mut WORKER: *mut u8;
    static INITIALIZE: unsafe fn() -> *mut *mut u8;
    static CALLBACK: u8;
    fn local(out: *mut u8, capture: *mut Capture, worker: *mut u8);
    fn foreign(out: *mut u8, queue: *mut u8, worker: *mut u8, capture: *mut Capture);
    fn queued(out: *mut u8, callback: *const u8, capture: *mut u8);
}
/// Requires valid output/capture and runtime pointers, nonretaining normal-return
/// helper contracts. The last seven capture bytes may be uninitialized.
#[unsafe(no_mangle)]
pub unsafe fn maximal_dispatch(out: *mut u8, capture: *mut Capture) -> *mut u8 {
    let mut worker = unsafe { WORKER };
    if worker.is_null() {
        let registry = unsafe { *INITIALIZE() };
        let queue = unsafe { registry.add(0x80) };
        worker = unsafe { WORKER };
        if worker.is_null() {
            let mut frame = MaybeUninit::<Queued>::uninit();
            let p = frame.as_mut_ptr();
            unsafe {
                ptr::copy_nonoverlapping(capture, ptr::addr_of_mut!((*p).capture), 1);
                ptr::addr_of_mut!((*p).registry_queue).write(queue);
                queued(out, &CALLBACK, p.cast());
            }
            return out;
        }
        if unsafe { *worker.add(0x110).cast::<*mut u8>() } != registry {
            unsafe { foreign(out, queue, worker, capture) };
            return out;
        }
    }
    unsafe { local(out, capture, worker) };
    out
}
