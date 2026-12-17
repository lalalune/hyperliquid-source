// SPDX-License-Identifier: MIT
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// RE-005 layout with a 104-byte non-dropping filler for the 112-byte caller slot.
include!("tags.rs");

#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}

#[cfg(not(feature = "control"))]
#[no_mangle]
pub fn io_drop() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}

#[test]
fn observed_result_layout() {
    assert_eq!(std::mem::size_of::<Error>(), 112);
    assert_eq!(std::mem::size_of::<std::io::Error>(), 8);
    drop(Error::E176);
    drop(Error::E192(rmp_serde::decode::Error::InvalidMarkerRead(
        std::io::Error::other("read"),
    )));
}
