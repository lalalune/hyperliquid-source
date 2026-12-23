#![allow(dead_code)]
//! Vec<E>::clone for a 0x160-byte, 16-aligned element (u32, u64, X) whose X part is cloned by an out-of-line call
//! (layout-equivalent stand-in). The program is compiled, never run.
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// 0x150 bytes, align 16. The Box<dyn Any> gives X a drop that may unwind, as the node's element drop does
/// (the node's cleanup after the Vec drop guard ends in a cannot-unwind call).
#[repr(C)]
pub struct X { s: String, d: Box<dyn std::any::Any>, p: u64, r: [u128; 18] }
impl Clone for X {
    #[inline(never)]
    fn clone(&self) -> Self { X { s: self.s.clone(), d: Box::new(()), p: self.p, r: self.r } }
}
/// rustc lays the tuple out as u64 at +0, u32 at +8, X at +0x10; the clone reads .0 (u32 at +8) first, as the node does.
pub type E = (u32, u64, X);
/// Callers: two users and an address-taken Vec clone, so that the clone stays one function and keeps its &Vec argument.
#[inline(never)] pub fn ve(v: &Vec<E>) -> Vec<E> { v.clone() }
#[inline(never)] pub fn we(v: &Vec<E>) -> (Vec<E>, Vec<E>) { (v.clone(), v.clone()) }
fn main() {
    black_box(ve as fn(_) -> _);
    black_box(we as fn(_) -> _);
    black_box(<Vec<E> as Clone>::clone as fn(&_) -> _);
}
