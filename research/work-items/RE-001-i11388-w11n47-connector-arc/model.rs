// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::sync::Arc;
use std::alloc::{GlobalAlloc,Layout};
struct Alloc;
unsafe extern "C" { fn release(p:*mut u8,n:usize,flags:usize); fn allocate(n:usize)->*mut u8; }
unsafe impl GlobalAlloc for Alloc {
 unsafe fn alloc(&self,l:Layout)->*mut u8 { allocate(l.size()) }
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) { release(p,l.size(),0) }
}
#[global_allocator] static ALLOC:Alloc=Alloc;
#[repr(C)] struct Payload([u64;3]);
unsafe extern "Rust" { fn drop_payload(p: *mut Payload); }
impl Drop for Payload { #[inline(never)] fn drop(&mut self) {unsafe {drop_payload(self)}} }
#[repr(C)] pub struct Config { prefix:[u64;4], overrides:Option<Payload>, tail:[u64;10] }
#[no_mangle] pub fn destroy(value:Arc<Config>) { drop(value); }
fn main() { std::hint::black_box(destroy as fn(Arc<Config>)); }

// Compile-time layout checks; opaque words do not assert recovered field types.
const _: () = {
 assert!(std::mem::size_of::<Config>() == 144);
 assert!(std::mem::align_of::<Config>() == 8);
 assert!(std::mem::offset_of!(Config, overrides) == 32);
 assert!(std::mem::size_of::<Option<Payload>>() == 32);
};
