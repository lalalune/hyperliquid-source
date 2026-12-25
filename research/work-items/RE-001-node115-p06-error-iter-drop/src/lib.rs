// SPDX-License-Identifier: MIT
// RE-001-node115-p06-error-iter-drop: vec::IntoIter drop over the shared Error of RE-001-i3925-vaults-error-drop.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, unchanged.
include!("tags.rs");

// As in RE-001-i3925-vaults-error-drop, the Error drop is referenced, which keeps it out of line.
#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}

// As in RE-001-i3925-vaults-error-drop: taking the address of the I/O drop keeps its by-address convention.
#[no_mangle]
pub fn io_drop() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}

// Option<Error>::None is the niche tag 418 (0x1a2) that the node body skips.
#[no_mangle]
pub fn opt_iter_drop() -> unsafe fn(*mut std::vec::IntoIter<Option<Error>>) {
    std::ptr::drop_in_place
}

// A second instance over the same element layout. With only one instance LLVM inlines differently and the
// IntoIter drop is 188 bytes instead of 225 (see README).
#[no_mangle]
pub fn res_iter_drop() -> unsafe fn(*mut std::vec::IntoIter<Result<(), Error>>) {
    std::ptr::drop_in_place
}
