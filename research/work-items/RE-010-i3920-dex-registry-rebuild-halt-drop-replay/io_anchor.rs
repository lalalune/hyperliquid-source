// SPDX-License-Identifier: MIT
// Preserve the pointer ABI at all three calls to the I/O-error destructor.
// Taking its address prevents ThinLTO from replacing *mut Error with its value.
#[no_mangle]
pub fn io_drop_address() -> unsafe fn(*mut std::io::Error) {
    core::ptr::drop_in_place::<std::io::Error>
}
