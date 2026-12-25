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
// Stand-in for rayon_core::job::JobResult<CollectResult<Vec<Row>>> (rayon 1.x layout: tag word, then start,
// total_len, initialized_len; the panic arm holds Box<dyn Any + Send>). Its drop glue is #115 0x36d5b50.
// drop_errvec3 is a build device like drop_errvec.
pub mod j { use super::*;
use std::any::Any;
pub struct SendPtr<T>(pub *mut T);
pub struct CollectResult<T> { pub start: SendPtr<T>, pub total_len: usize, pub initialized_len: usize }
impl<T> Drop for CollectResult<T> {
    fn drop(&mut self) {
        unsafe { core::ptr::drop_in_place(core::ptr::slice_from_raw_parts_mut(self.start.0, self.initialized_len)); }
    }
}
pub enum JobResult<T> { None, Ok(T), Panic(Box<dyn Any + Send>) }
#[no_mangle]
pub unsafe fn drop_job(p: *mut JobResult<CollectResult<Vec<Row>>>) { core::ptr::drop_in_place(p) }
#[no_mangle]
pub unsafe fn drop_errvec3(e: *mut Vec<Error>) { core::ptr::drop_in_place(e) } }
// 0x420ca80 (one caller, 0x3d72280): an order status result becomes a reply status, and an error becomes the
// Error variant with its reply text. The error converter is out of line (0x46de430 in the node; here describe(),
// which calls an external stand-in). Field and type names are stand-ins; the layout is read from the node:
// tag byte, Option<[u8; 16]> at +1, u64 at +0x18, f64 at +0x20, u64 at +0x28, String at +8 in variant 4.
pub mod r { use super::*;
unsafe extern "Rust" { fn ext_describe(e: &Error, flag: bool) -> String; }
#[inline(never)]
pub fn describe(e: &Error, flag: bool) -> String { unsafe { ext_describe(e, flag) } }
pub enum Status { Filled { cloid: Option<[u8; 16]>, oid: u64, avg_px: f64, sz: u64 }, Resting { cloid: Option<[u8; 16]>, oid: u64 }, Waiting, Triggering }
pub enum Reply { Filled { cloid: Option<[u8; 16]>, oid: u64, avg_px: f64, sz: u64 }, Resting { cloid: Option<[u8; 16]>, oid: u64 }, Waiting, Triggering, Error(String) }
#[no_mangle]
pub fn reply(flag: bool, r: Result<Status, Error>) -> Reply { match r {
    Ok(s) => match s { Status::Filled { cloid, oid, avg_px, sz } => Reply::Filled { cloid, oid, avg_px, sz },
    Status::Resting { cloid, oid } => Reply::Resting { cloid, oid }, Status::Waiting => Reply::Waiting, Status::Triggering => Reply::Triggering },
    Err(e) => { let m = describe(&e, flag); Reply::Error(m) } } }
}
