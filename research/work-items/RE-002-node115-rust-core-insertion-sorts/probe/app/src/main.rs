//! Sorts and map collections whose insertion sorts are compared with node 115. Compiled, never run.
//! Names and payload types are stand-ins; key fields, their offsets and their order are recovered.
use std::collections::BTreeMap;
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind { A, B, C }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Flag { A, B(bool) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key64 { pub a: u64, pub b: u64, pub k: Kind, pub c: u64, pub h: [u8; 32] }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key48 { pub h: [u8; 32], pub a: u64, pub b: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { pub date: i32, pub secs: u32, pub frac: u32 }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Row<const A: usize, K, const B: usize> { pub a: [u64; A], pub k: K, pub b: [u64; B] }
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rev<const A: usize, const B: usize> { pub a: [u64; A], pub lo: u64, pub hi: u64, pub b: [u64; B] }
#[no_mangle] #[inline(never)] pub fn f_m136(v: Vec<(Key64, [u64; 9])>) { black_box(v.into_iter().collect::<BTreeMap<_, _>>()); }
#[no_mangle] #[inline(never)] pub fn f_m104(v: Vec<(Key64, [u64; 5])>) { black_box(v.into_iter().collect::<BTreeMap<_, _>>()); }
#[no_mangle] #[inline(never)] pub fn f_m112(v: Vec<(Key48, [u64; 8])>) { black_box(v.into_iter().collect::<BTreeMap<_, _>>()); }
#[no_mangle] #[inline(never)] pub fn s_r168_st(v: &mut [Row<9, u64, 11>]) { v.sort_by(|a, b| a.k.cmp(&b.k)) }
#[no_mangle] #[inline(never)] pub fn s_r224_st(v: &mut [Row<26, u64, 1>]) { v.sort_by(|a, b| a.k.cmp(&b.k)) }
#[no_mangle] #[inline(never)] pub fn s_r56_st(v: &mut [Row<5, u64, 1>]) { v.sort_by(|a, b| a.k.cmp(&b.k)) }
#[no_mangle] #[inline(never)] pub fn s_r64_st(v: &mut [Row<6, Time, 0>]) { v.sort_by(|a, b| a.k.cmp(&b.k)) }
#[no_mangle] #[inline(never)] pub fn s_r168b_st(v: &mut [Rev<14, 5>]) { v.sort_by(|a, b| (a.hi, a.lo).cmp(&(b.hi, b.lo))) }
#[no_mangle] #[inline(never)] pub fn s_ref_st(v: &mut [(&[u8; 20], &u64)]) { v.sort_by(|a, b| a.0.cmp(b.0)) }
#[no_mangle] #[inline(never)] pub fn f_rflag(v: Vec<(std::cmp::Reverse<Flag>, String)>) { black_box(v.into_iter().collect::<BTreeMap<_, _>>()); }
#[no_mangle] #[inline(never)] pub fn m136_key(v: &mut [(Key64, [u64; 9])]) { v.sort_by_key(|a| a.0) }
#[no_mangle] #[inline(never)] pub fn m104_key(v: &mut [(Key64, [u64; 5])]) { v.sort_by_key(|a| a.0) }
#[no_mangle] #[inline(never)] pub fn m136_un(v: &mut [(Key64, [u64; 9])]) { v.sort_unstable_by(|a, b| a.0.cmp(&b.0)) }
#[no_mangle] #[inline(never)] pub fn m104_un(v: &mut [(Key64, [u64; 5])]) { v.sort_unstable_by(|a, b| a.0.cmp(&b.0)) }
#[no_mangle] #[inline(never)] pub fn k_r64_un(v: &mut [Row<6, Time, 0>]) { v.sort_unstable_by_key(|a| a.k) }
fn main() {
    black_box(m136_key as *const ());
    black_box(m104_key as *const ());
    black_box(m136_un as *const ());
    black_box(m104_un as *const ());
    black_box(k_r64_un as *const ());
    black_box(f_rflag as *const ());
    black_box(f_m136 as *const ());
    black_box(f_m104 as *const ());
    black_box(f_m112 as *const ());
    black_box(s_r168_st as *const ());
    black_box(s_r224_st as *const ());
    black_box(s_r56_st as *const ());
    black_box(s_r64_st as *const ());
    black_box(s_r168b_st as *const ());
    black_box(s_ref_st as *const ());
}
