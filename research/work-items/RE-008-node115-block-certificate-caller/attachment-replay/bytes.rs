//! Offline ABI for the inner owner. Never linked to the captured node.
use std::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
pub struct Bytes {
    pub strong: AtomicUsize,
    pub weak: AtomicUsize,
    pub capacity: usize,
    pub data: *mut u8,
    pub length: usize,
}

unsafe extern "C" {
    fn free_storage(data: *mut u8, size: usize, flags: i32);
}

/// # Safety
/// Requires a valid final strong release, matching allocation and helper.
#[no_mangle]
pub unsafe extern "C" fn release_bytes(slot: &*mut Bytes) {
    let ptr = *slot;
    let bytes = &*ptr;
    if bytes.capacity != 0 {
        free_storage(bytes.data, bytes.capacity, 0);
    }
    if ptr.addr() != usize::MAX && bytes.weak.fetch_sub(1, Ordering::Release) == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        free_storage(ptr.cast(), size_of::<Bytes>(), 0);
    }
}
