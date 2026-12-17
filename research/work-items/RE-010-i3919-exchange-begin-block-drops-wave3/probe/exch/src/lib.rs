//! RE-010 probe (MIT) for six exchange begin-block drop functions in node #115 0x2bdf8f0.
//! T1 and T2 are 160-byte enums: a large enum whose u16 tag ranges over 0..=0x1a1 at +0,
//! or (niche value 0x1a2) another 152-byte payload at +8. Big, P, Y1 and Y2 are stand-ins:
//! only sizes, the tag niche and out-of-line drops that may unwind are fixed by the target.
extern crate base;
use std::hint::black_box;
pub struct P { pub d: [u64; 13] }
impl Drop for P { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!("x") } black_box(&mut self.d); } }
#[repr(u16)]
pub enum Big { A(P, String) = 0, B(String, P) = 1, C(Vec<u64>, String) = 2, D(P) = 3, Z(String, String, P) = 0x1a1 }
pub struct Y1 { pub d: [u64; 19] }
impl Drop for Y1 { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!("x") } black_box(&mut self.d); } }
pub struct Y2 { pub d: [u64; 19] }
impl Drop for Y2 { #[inline(never)] fn drop(&mut self) { if black_box(false) { panic!("x") } black_box(&mut self.d); } }
pub enum T1 { B(Y1), A(Big) }
pub enum T2 { B(Y2), A(Big) }
#[unsafe(no_mangle)]
pub fn drop_t1(x: Box<T1>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_t2(x: Box<T2>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_v1(x: Box<Vec<T1>>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_v2(x: Box<Vec<T2>>) -> Box<dyn std::any::Any> { x }
