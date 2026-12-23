#![no_std]
use core::sync::atomic::{AtomicPtr, Ordering};
unsafe extern "C-unwind" {
    fn discard_inner(p: *mut u8);
    fn signal_inner(p: *mut AtomicPtr<u8>, mode: u32);
    fn wrong(msg: *const u8, encoded: usize, loc: *const u8) -> !;
    fn busy(loc: *const u8) -> !;
}
unsafe extern "C" {
    fn free_block(p: *mut u8, size: usize, mode: usize);
}
#[inline(never)]
unsafe fn discard(p: *mut u8) {
    discard_inner(p)
}
#[inline(never)]
#[no_mangle]
pub unsafe fn signal(p: *mut AtomicPtr<u8>, mode: u32) {
    signal_inner(p, mode)
}
struct Borrow(*mut usize);
impl Drop for Borrow {
    fn drop(&mut self) {
        unsafe {
            *self.0 = (*self.0).wrapping_add(1);
        }
    }
}
struct Block(*mut u8);
impl Drop for Block {
    fn drop(&mut self) {
        unsafe { free_block(self.0, 152, 0) }
    }
}
// Model the location records without persisting the build directory.
#[repr(C)]
struct Site {
    file: &'static str,
    line: u32,
    column: u32,
}
const FILE: &str = "tokio/src/runtime/scheduler/current_thread/mod.rs";
static WRONG: Site = Site {
    file: FILE,
    line: 916,
    column: 36,
};
static BUSY: Site = Site {
    file: FILE,
    line: 918,
    column: 42,
};
#[cold]
unsafe fn fail() {
    let msg = b"expected `CurrentThread::Context`";
    wrong(
        msg.as_ptr(),
        (msg.len() << 1) | 1,
        &raw const WRONG as *const u8,
    )
}
#[cold]
unsafe fn conflict() {
    busy(&raw const BUSY as *const u8)
}
/// Static comparison only. Requires a valid guard, shared storage and
/// matching external helper contracts. The helper bodies are excluded.
#[no_mangle]
pub unsafe fn restore(p: *mut usize) {
    if *p.cast::<u32>() == 1 {
        fail()
    }
    let count = p.add(2);
    if *count != 0 {
        conflict()
    }
    *count = usize::MAX;
    let _borrow = Borrow(count);
    let incoming = core::ptr::replace(p.add(3), 0) as *mut u8;
    if !incoming.is_null() {
        let shared = p.add(8).cast::<*mut AtomicPtr<u8>>();
        let old = (&*(*shared).add(4)).swap(incoming, Ordering::AcqRel);
        if !old.is_null() {
            let _block = Block(old);
            discard(old);
        }
        signal(*shared, 0);
    }
}
