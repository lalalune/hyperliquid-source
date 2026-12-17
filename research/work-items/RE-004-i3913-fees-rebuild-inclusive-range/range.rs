// SPDX-License-Identifier: MIT
// Independently authored from node #115 instructions; opaque helpers are not recovered.
#![no_std]
#[repr(C)]
pub struct Range { pub first: u64, pub last: u64, pub exhausted: u8 }
#[repr(C)]
pub struct Consumer { pub origin: *const u64, pub capture: [u64; 7] }
#[repr(C)]
pub struct Frame { pub zero: u64, pub count: u64, pub first: u64, pub consumer: Consumer }
unsafe extern "Rust" {
    fn tls_cell(initialize: bool) -> *const *const u8;
    static REGISTRY: unsafe fn() -> *const *const u8;
    fn traverse(out: *mut u64, count: u64, start: u64, splits: u64,
        minimum: u64, base: u64, length: u64, consumer: *mut Consumer);
    #[cold]
    fn maximal(out: *mut u64, range: *const [u64; 3]);
}
#[unsafe(no_mangle)]
pub unsafe fn fee_inclusive(out: *mut u64, range: &Range, capture: &[u64; 7]) -> *mut u64 {
    if range.first > range.last || range.exhausted != 0 {
        unsafe { *out = 2 };
    } else if range.last == u64::MAX {
        let fallback = [range.first, u64::MAX, u64::MAX];
        unsafe { maximal(out, &fallback) };
    } else {
        let count = (range.last + 1).saturating_sub(range.first);
        let mut frame = core::mem::MaybeUninit::<Frame>::uninit();
        let f = frame.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*f).zero).write(0);
            core::ptr::addr_of_mut!((*f).count).write(count);
            core::ptr::addr_of_mut!((*f).first).write(range.first);
            core::ptr::addr_of_mut!((*f).consumer.origin).write(core::ptr::addr_of!((*f).first));
            core::ptr::addr_of_mut!((*f).consumer.capture).write(*capture);
        }
        let worker = unsafe { *tls_cell(false) };
        let cell = if worker.is_null() { unsafe { REGISTRY() } }
            else { unsafe { worker.add(0x110).cast::<*const u8>() } };
        let registry = unsafe { *cell };
        let available = unsafe { *registry.add(0x208).cast::<u64>() };
        let splits = available.max(u64::from(count == u64::MAX));
        unsafe { traverse(out, count, 0, splits, 1, 0, count, core::ptr::addr_of_mut!((*f).consumer)) };
    }
    out
}
