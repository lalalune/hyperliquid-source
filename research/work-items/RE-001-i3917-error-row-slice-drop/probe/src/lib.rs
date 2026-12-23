// SPDX-License-Identifier: MIT
// Probe for the #115 slice drop 0x36d3e10: core::ptr::drop_in_place::<[Vec<Row>]> for 112-byte error rows.
// The error model is RE-005-node115-error-drop-glue's (lib.rs, tags.rs), with one change: E0 holds [u64; 13]
// instead of [u64; 11], so the error is 112 bytes as in #115 (RE-010-node115-error-drop-copies). Its drop code
// does not depend on that payload and stays 842 bytes. Only object code is compared; nothing runs against the node.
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
// The slice drop sits in its own module. drop_errvec is a build device: a second user of the error drop in that
// codegen unit keeps the error drop out of line, so the row drop (tag test) is inlined as in #115.
pub mod v { use super::*;
#[no_mangle]
pub unsafe fn drop_vecs(p: *mut [Vec<Row>]) { core::ptr::drop_in_place(p) }
#[no_mangle]
pub unsafe fn drop_errvec(e: *mut Vec<Error>) { core::ptr::drop_in_place(e) } }
pub type Row = Option<Error>;
const _: () = assert!(std::mem::size_of::<Error>() == 0x70);
const _: () = assert!(std::mem::size_of::<Row>() == 0x70);
