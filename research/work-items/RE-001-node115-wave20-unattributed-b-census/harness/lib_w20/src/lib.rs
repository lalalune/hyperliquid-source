#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod drops;
pub mod gen_drops;

use core::hint::black_box;
use std::collections::BTreeMap;

#[inline(never)] pub fn e01(mut v: Vec<(u64, u64)>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e02(mut v: Vec<[u64; 2]>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e03(mut v: Vec<(u64, u64)>) { v.sort_by(|a, b| a.0.cmp(&b.0)); black_box(v); }
#[inline(never)] pub fn e04(mut v: Vec<(f64, f64)>) { v.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap()); black_box(v); }
#[inline(never)] pub fn e05(mut v: Vec<(u64, u64)>) { v.sort_by_key(|x| x.1); black_box(v); }
#[inline(never)] pub fn e06(mut v: Vec<(u64, u64)>) { v.sort_by(|a, b| b.1.cmp(&a.1)); black_box(v); }
#[inline(never)] pub fn e07(v: Vec<(u64, u64)>) -> BTreeMap<u64, u64> { v.into_iter().collect() }
#[inline(never)] pub fn e08(mut v: Vec<(i64, u32)>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e09(mut v: Vec<(u64, bool)>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e10(mut v: Vec<u128>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e11(mut v: Vec<(u64, u64)>) { v.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1))); black_box(v); }
#[inline(never)] pub fn e12(mut v: Vec<(f64, u64)>) { v.sort_by(|a, b| a.0.total_cmp(&b.0)); black_box(v); }
#[inline(never)] pub fn e13(mut v: Vec<(u64, u64)>, c: &u64) { v.sort_by_key(|x| x.0 ^ *c); black_box(v); }
#[inline(never)] pub fn e14(v: Vec<(u64, u64)>) -> std::collections::BTreeSet<(u64, u64)> { v.into_iter().collect() }
#[inline(never)] pub fn e15(mut v: Vec<(u64, u64)>) { v.sort_by(|a, b| black_box(a.0).cmp(&b.0)); black_box(v); }
#[inline(never)] pub fn e16(mut v: Vec<&str>) { v.sort(); black_box(v); }
#[inline(never)] pub fn e17(mut v: Vec<(u32, u32, u64)>) { v.sort(); black_box(v); }

#[inline(never)] pub fn sa<T: Ord>(mut v: Vec<T>) { v.sort(); black_box(v); }
#[inline(never)] pub fn sk<T, K: Ord>(mut v: Vec<T>, f: fn(&T) -> K) { v.sort_by_key(f); black_box(v); }

#[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct B<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for B<N> { fn default() -> Self { Self([0; N]) } }
#[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct H<const N: usize>(pub [u16; N]);
impl<const N: usize> Default for H<N> { fn default() -> Self { Self([0; N]) } }
#[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct W<const N: usize>(pub [u32; N]);
impl<const N: usize> Default for W<N> { fn default() -> Self { Self([0; N]) } }
#[repr(C)] #[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)] pub struct Q<const N: usize>(pub [u64; N]);
impl<const N: usize> Default for Q<N> { fn default() -> Self { Self([0; N]) } }

fn mk<T: Default + Clone>(n: usize) -> Vec<T> { vec![T::default(); n] }

pub fn run_sizes(n: usize) {
    sa(mk::<W<3>>(n)); sa(mk::<Q<2>>(n)); sa(mk::<H<11>>(n)); sa(mk::<Q<3>>(n)); sa(mk::<Q<4>>(n));
    sa(mk::<Q<5>>(n)); sa(mk::<B<41>>(n)); sa(mk::<Q<6>>(n)); sa(mk::<Q<7>>(n)); sa(mk::<H<31>>(n));
    sa(mk::<Q<8>>(n)); sa(mk::<Q<9>>(n)); sa(mk::<Q<10>>(n)); sa(mk::<W<5>>(n)); sa(mk::<W<7>>(n));
    sk(mk::<Q<3>>(n), |x| x.0[1]); sk(mk::<Q<5>>(n), |x| x.0[1]);
}

pub fn run_all(buf: &[u8]) {
    run_sizes(buf.len());
    drops::run(buf.len());
    gen_drops::run();
    let n = buf.len() as u64;
    let p: Vec<(u64, u64)> = (0..n).map(|i| (i, n - i)).collect();
    e01(p.clone()); e02(p.iter().map(|x| [x.0, x.1]).collect());
    e03(p.clone()); e04(p.iter().map(|x| (x.0 as f64, x.1 as f64)).collect());
    e05(p.clone()); e06(p.clone()); black_box(e07(p.clone()));
    e08(p.iter().map(|x| (x.0 as i64, x.1 as u32)).collect());
    e09(p.iter().map(|x| (x.0, x.1 > 3)).collect());
    e10(p.iter().map(|x| x.0 as u128).collect());
    e11(p.clone()); e12(p.iter().map(|x| (x.0 as f64, x.1)).collect());
    e13(p.clone(), &n); black_box(e14(p.clone())); e15(p.clone());
    let s = String::from_utf8_lossy(buf).into_owned();
    e16(s.split(',').collect());
    e17(p.iter().map(|x| (x.0 as u32, x.1 as u32, x.0)).collect());
}
