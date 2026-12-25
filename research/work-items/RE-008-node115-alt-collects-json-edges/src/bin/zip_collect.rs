#![allow(dead_code)]
#[path = "../alloc.rs"]
mod alloc;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Id([u64; 4]);
pub type Handle = std::sync::Arc<Vec<u8>>;
#[inline(never)]
#[no_mangle]
pub fn collect_5acc6d0(i: std::iter::Zip<std::iter::Copied<std::slice::Iter<'_, Id>>, std::vec::IntoIter<Handle>>) -> Vec<(Id, Handle)> { i.collect() }
#[inline(never)] unsafe fn a(p: *mut std::vec::IntoIter<Handle>, q: *mut std::vec::IntoIter<Handle>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] unsafe fn b(p: *mut Vec<(Id, Handle)>, q: *mut Vec<(Id, Handle)>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
fn main() { black_box((collect_5acc6d0 as *const (), a as *const (), b as *const ())); }
