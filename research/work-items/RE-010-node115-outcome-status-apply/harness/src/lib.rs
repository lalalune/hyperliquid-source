//! Outcome status apply step (node 115: 0x2c26b80, 0x555d200, 0x555d320; 273 bytes each).
//!
//! Observed in the target: the function takes (&mut Outer, &A, Option<B>). It copies 0xb0 bytes
//! of A (offset 0x10) to the stack and calls a cross-crate function through a GOT slot with
//! (&mut Outer+0x438, A+0xc0, A[0], A[8], &copy). When the Option holds a value (niche: word 0
//! != 0x8000000000000000) it reads B+0x50, moves the first 0x50 bytes of B to the stack and calls
//! a second GOT function with (&mut Outer+0x438, B+0x50, &copy), then drops the copy: two byte
//! buffers at 0 and 0x18 and a BTreeMap at 0x38. The second callee clones both buffers from its
//! argument (0x3c04430), so it takes the value by reference.
//! Stand-ins: every name, the meaning of every field, the bodies of m1/m2, P = two u64 (the
//! target passes it in two registers), V = 22 u64, BTreeMap<u64, u64>.
//! Build devices: m1/m2 live in another module (another codegen unit, so LLVM does not see their
//! attributes); m2 takes &mut (so the cleanup pad drops the copy, as in the target); the call goes
//! through an inlined wrapper whose parameter order (key, v, p) makes the V copy precede the P loads.
#![allow(dead_code)]
pub mod ty {
    use std::collections::BTreeMap;
    #[derive(Clone, Copy)]
    pub struct V { pub w: [u64; 22] }
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct P { pub a: u64, pub b: u64 }
    /// repr(C): P at 0, V at 0x10, key at 0xc0 as in the target.
    #[repr(C)]
    pub struct A { pub p: P, pub v: V, pub key: u64 }
    pub struct Inner { pub s1: String, pub s2: String, pub x: u64, pub map: BTreeMap<u64, u64> }
    pub struct B { pub inner: Inner, pub id: u64 }
}
pub mod t {
    use std::collections::BTreeMap;
    use super::ty::*;
    pub struct T { pub n: u64, pub m: BTreeMap<u64, u64> }
    impl T {
        #[inline(never)]
        pub fn m1(&mut self, key: u64, w: P, v: V) {
            self.n = self.n.wrapping_add(key ^ w.a ^ w.b ^ v.w[3]);
            if self.n == 7 { panic!("x") }
            std::hint::black_box(&v);
        }
        #[inline]
        pub fn m1w(&mut self, key: u64, v: V, p: P) { self.m1(key, p, v) }
        #[inline(never)]
        pub fn m2(&mut self, id: u64, b: &mut Inner) {
            self.m.insert(id, b.x + b.s1.len() as u64 + b.s2.len() as u64);
        }
    }
}
pub use t::*;
pub use ty::*;
/// The target reaches the callee state at +0x438.
#[repr(C)]
pub struct S { pub pad: [u8; 0x438], pub t: T }
impl S {
    /// Compared function.
    #[inline(never)]
    pub fn apply(&mut self, a: &A, opt: Option<B>) {
        let t = &mut self.t;
        t.m1w(a.key, a.v, a.p);
        if let Some(B { id, mut inner }) = opt { t.m2(id, &mut inner); }
    }
}
