//! MIT. RE-002 #11389: layout-equivalent drop_in_place for node #115 0x29efc10 (176 B, revm_context::evm::Evm drop).
#![allow(dead_code, private_interfaces)]
mod allocator;
use std::hint::black_box;

#[inline(never)] fn touch_unwind(p: *mut u8) { black_box(p); if black_box(false) { panic!("u"); } }

#[repr(C)] struct DropCtx([u64; 0x3e0 / 8]);
impl Drop for DropCtx { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }

#[repr(C)] struct SubA([u64; 0x1b0 / 8]);
impl Drop for SubA { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }
#[repr(C)] struct SubB([u64; 0x50 / 8]);
impl Drop for SubB { #[inline(never)] fn drop(&mut self) { touch_unwind(self as *mut _ as *mut u8); } }

#[repr(C)] struct Elem512 { a: SubA, b: SubB }
const _: () = assert!(std::mem::size_of::<Elem512>() == 512);

#[repr(C)] struct FrameStackLike { hdr: [u64; 2], stack: Vec<Elem512> }

#[repr(C)]
pub struct EvmLike {
    ctx: DropCtx,
    instr: Box<[u8; 0xa00]>,
    pad: [u64; 3],
    frames: FrameStackLike,
}

const _: () = {
    assert!(std::mem::offset_of!(EvmLike, instr) == 0x3e0);
    assert!(std::mem::offset_of!(EvmLike, frames) == 0x400);
};

mod m_other {
    use super::*;
    #[inline(never)] pub fn dv1(v: Vec<Elem512>) { drop(v); }
    #[inline(never)] pub fn dv2(v: Vec<Elem512>) { drop(v); }
    #[inline(never)] pub fn dv3(v: Vec<Elem512>) { drop(v); }
    #[inline(never)] pub fn dv4(v: Vec<Elem512>) { drop(v); }
    #[inline(never)] pub fn dfs1(f: FrameStackLike) { drop(f); }
    #[inline(never)] pub fn dfs2(f: FrameStackLike) { drop(f); }
}

fn main() {
    black_box(core::ptr::drop_in_place::<EvmLike> as *const ());
    black_box(core::ptr::drop_in_place::<FrameStackLike> as *const ());
    black_box((
        m_other::dv1 as *const (), m_other::dv2 as *const (),
        m_other::dv3 as *const (), m_other::dv4 as *const (),
        m_other::dfs1 as *const (), m_other::dfs2 as *const (),
    ));
}
