#![allow(dead_code)]
//! Clean-room probe for node 115 0x54cf3c0 / 0x54cf1b0 / 0x2bf2a60 (dex_registry, issue 3920, MIT). Types are layout stand-ins.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1map;
mod st;
use st::*;
fn main() {
    let s: &mut St = unsafe { &mut *core::hint::black_box(8 as *mut St) };
    let k: Kind = unsafe { core::mem::transmute(core::hint::black_box(1u8)) };
    set_px_a(s, k, core::hint::black_box(1.0), core::hint::black_box(2.0));
    let s1: &mut St1 = unsafe { &mut *core::hint::black_box(8 as *mut St1) };
    set_px_b(s1, k, core::hint::black_box(1.0), core::hint::black_box(2.0));
}
