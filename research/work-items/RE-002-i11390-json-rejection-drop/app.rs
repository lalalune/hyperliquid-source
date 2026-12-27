// SPDX-License-Identifier: MIT
// Compile-only layout probe. None of the error objects are instantiated.
#![allow(dead_code)]
mod jem_shim;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
pub struct Inner(Box<dyn std::error::Error + Send + Sync>);
pub struct Data(Inner);
pub struct Syntax(Inner);
pub struct TooLarge(Inner);
pub struct Other(Inner);
pub enum Buffer {
    Limit(TooLarge),
    Unknown(Other),
}
pub enum Kind {
    Data(Data),
    Syntax(Syntax),
    Missing,
    Bytes(Buffer),
}
const _: () = assert!(size_of::<Kind>() == 24);
#[no_mangle]
pub fn keep() -> *const () {
    std::ptr::drop_in_place::<Kind> as *const ()
}
