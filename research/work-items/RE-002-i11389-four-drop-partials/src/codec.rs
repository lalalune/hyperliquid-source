//! MIT. RE-002 #11389: layout-equivalent drop_in_place for node #115 0x2a93c50 (95 B, h2::codec::Codec drop).
#![allow(dead_code, private_interfaces)]
use std::hint::black_box;

#[inline(never)] fn touch_unwind(p: *mut u8) { black_box(p); if black_box(false) { panic!("u"); } }

#[repr(C)] struct DropA([u64; 0x6c0 / 8]);
impl Drop for DropA { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }
#[repr(C)] struct DropB([u64; 0x20 / 8]);
impl Drop for DropB { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }
#[repr(C)] struct DropC(u64);
impl Drop for DropC { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }

#[repr(C)]
pub struct CodecLike { a: DropA, b: DropB, c: DropC }

const _: () = {
    assert!(std::mem::offset_of!(CodecLike, b) == 0x6c0);
    assert!(std::mem::offset_of!(CodecLike, c) == 0x6e0);
};

fn main() {
    black_box(core::ptr::drop_in_place::<CodecLike> as *const ());
}
