//! p05 probe (MIT) for six node #115 drop-glue functions of two wrappers around a 160-byte reply enum.
//! Copied from RE-010-i3919-exchange-begin-block-drops-wave3 (Big, P, Y2, T2 are its stand-ins).
//! T2: a large enum whose u16 tag ranges over 0..=0x1a1 at +0, or (niche value 0x1a2) a 152-byte payload at +8.
//! OA: two variants, the T2-carrying one first and a unit variant second (niche value 0x1a3), like Poll<T2>.
//! WA: two variants whose first field is 16-byte aligned, so the tag widens to 16 bytes at +0 and the
//! payload (T2 or Big) sits at +0x10. Only sizes, niches, tag width and out-of-line drops are fixed by the target.
extern crate base;
use std::hint::black_box;
pub struct P { pub d: [u64; 13] }
impl Drop for P { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!("x") } black_box(&mut self.d); } }
#[repr(u16)]
pub enum Big { A(P, String) = 0, B(String, P) = 1, C(Vec<u64>, String) = 2, D(P) = 3, Z(String, String, P) = 0x1a1 }
pub struct Y2 { pub d: [u64; 19] }
impl Drop for Y2 { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!("x") } black_box(&mut self.d); } }
pub enum T2 { B(Y2), A(Big) }
pub enum OA { S(T2), N }
#[repr(align(16))]
pub struct Z16;
pub enum WA { A(Z16, T2), B(Z16, Big) }
#[unsafe(no_mangle)]
pub fn drop_oa(x: Box<OA>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_wa(x: Box<WA>) -> Box<dyn std::any::Any> { x }
