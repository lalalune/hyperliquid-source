// SPDX-License-Identifier: MIT
use std::{collections::BTreeMap, net::SocketAddr, alloc::{GlobalAlloc, Layout}};
struct Alloc;
extern "C" { fn release(p:*mut u8,n:usize,flags:i32); fn allocate(n:usize)->*mut u8; }
unsafe impl GlobalAlloc for Alloc {
 unsafe fn alloc(&self,l:Layout)->*mut u8 { allocate(l.size()) }
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) { release(p,l.size(),0) }
}
#[global_allocator] static ALLOC:Alloc=Alloc;
fn main() { std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<String,SocketAddr>> as unsafe fn(*mut BTreeMap<String,SocketAddr>)); }
