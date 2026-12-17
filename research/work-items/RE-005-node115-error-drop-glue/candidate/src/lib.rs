// SPDX-License-Identifier: MIT
// Layout model for the #115 error drop glue at 0x36dae30 and its out-of-line callee 0x36dfe60.
// Only the object code of core::ptr::drop_in_place is compared; nothing here is executed against the node.
// The global allocator sits in its own module (own codegen unit), as it is outside the error crate in the node.
mod galloc {
    use tikv_jemallocator::Jemalloc;
    #[global_allocator]
    static GLOBAL: Jemalloc = Jemalloc;
}
include!("tags.rs");
#[no_mangle]
pub unsafe fn drop_error(e: *mut Error) { core::ptr::drop_in_place(e) }
#[no_mangle]
pub unsafe fn drop_error2(e: *mut Error) { core::ptr::drop_in_place(e) }
