// Final crate of the probe, compiled by build.sh and never run. SJ5623bb0 is a layout-equivalent stand-in for a
// rayon_core StackJob: an Option of a closure that owns a drained slice producer of byte-sized Copy items, and a
// JobResult (None / Ok / Panic(Box of dyn Any + Send)) whose Ok value is a CollectResult of 0x88-byte items, each
// owning a Vec of 0x90-byte rows with a byte buffer at +0x20. The names are not the node's type names.
#![allow(non_camel_case_types, dead_code)]
extern crate dep;
use std::hint::black_box;
use std::any::Any;
pub fn keep<T>() { black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T)); }
type U<const N: usize> = [u64; N];
pub struct DrainP<T>(*mut T, usize);
impl<T> Drop for DrainP<T> { fn drop(&mut self) { let (p, n) = (std::mem::replace(&mut self.0, std::ptr::dangling_mut()), std::mem::replace(&mut self.1, 0)); unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(p, n)) } } }
pub enum JR<T> { N, O(T), P(Box<dyn Any + Send>) }
pub struct CR<T> { start: *mut T, total: usize, init: usize }
impl<T> Drop for CR<T> { fn drop(&mut self) { unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.start, self.init)) } } }
#[repr(C)] pub struct R90(U<4>, Vec<u8>, U<11>);
#[repr(C)] pub struct T88(U<3>, Vec<R90>, U<11>);
#[repr(C)] pub struct F5623bb0(U<2>, DrainP<u8>, U<3>);
#[repr(C)] pub struct SJ5623bb0(Option<F5623bb0>, JR<CR<T88>>, U<2>);
fn main() {
    keep::<SJ5623bb0>();
}
