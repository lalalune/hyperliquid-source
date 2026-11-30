#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Wave-20 sysroot monomorphisation harness for node #115 (RE-002).
//! Only unmodified rustc 1.95.0 sysroot generics are instantiated here; the
//! element types are plain primitive arrays whose (size, align) reproduce
//! layouts derived from node #115 machine code (see ../gen_harness.py).

pub mod btl;
pub mod ctx;
pub mod gen_ctx;
pub mod gen_bt;
pub mod gen_vd;
pub mod vdq;

pub fn run_all(_n: usize) {
    gen_bt::run();
    gen_ctx::run();
    gen_vd::run();
}
