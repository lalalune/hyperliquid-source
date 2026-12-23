//! Static comparison only. The two external allocator boundaries are unresolved.
extern "C" {
    fn allocate_bytes(size: usize) -> *mut u8;
    fn allocation_failed(align: usize, size: usize) -> !;
}

/// # Safety
/// The provider must return null or fresh storage compatible with String's allocator.
#[no_mangle]
pub unsafe fn first_token_name() -> String {
    let name = b"USDC";
    let buffer = allocate_bytes(name.len());
    if buffer.is_null() {
        allocation_failed(1, name.len());
    }
    buffer.copy_from_nonoverlapping(name.as_ptr(), name.len());
    String::from_raw_parts(buffer, name.len(), name.len())
}

#[no_mangle]
pub fn standard_name_probe() -> String {
    String::from("USDC")
}
