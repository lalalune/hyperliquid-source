#![no_std]
use core::any::Any;
unsafe extern "C" {
    fn allocate(size: usize) -> *mut u8;
    fn failed(align: usize, size: usize) -> !;
}

/// # Safety
/// The allocator must supply fresh storage aligned for a string slice on success.
/// The caller owns that storage and must release it with the matching allocator.
#[unsafe(no_mangle)]
pub unsafe fn take_box(payload: &mut &'static str) -> *mut (dyn Any + Send) {
    let value = *payload;
    let ptr = unsafe { allocate(size_of_val(&value)) }.cast::<&'static str>();
    if ptr.is_null() {
        unsafe { failed(align_of_val(&value), size_of_val(&value)) }
    }
    unsafe { ptr.write(value) };
    ptr
}
