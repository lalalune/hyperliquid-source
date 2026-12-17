//! Object-only layout probe. Foreign edges are unresolved and never linked.
//! Payload and Block stand for opaque 72- and 24-byte fields.
use std::collections::VecDeque;
#[repr(C)]
struct Payload([u64; 9]);
extern "C-unwind" {
    fn discard(p: &mut Payload);
}
extern "C" {
    fn release(addr: u64, bytes: u64, extra: u64);
}
#[repr(C)]
pub struct Block(u64, u64, u64);
impl Drop for Block {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { release(self.1, self.0, 0) }
        }
    }
}
#[inline(never)]
fn field(p: &mut Payload) {
    unsafe { discard(p) }
}
impl Drop for Payload {
    fn drop(&mut self) {
        field(self)
    }
}
#[repr(C)]
struct Entry(Block, Payload);
#[no_mangle]
fn destroy(v: VecDeque<Entry>) {
    drop(v)
}
#[no_mangle]
fn destroy_pair(v: (VecDeque<Entry>, VecDeque<Entry>)) {
    drop(v)
}
