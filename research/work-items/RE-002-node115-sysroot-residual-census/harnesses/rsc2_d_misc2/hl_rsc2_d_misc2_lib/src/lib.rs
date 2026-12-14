#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box as bb;
#[inline(never)] pub fn chain_setc(o: Option<u64>, m: &BTreeSet<u64>) -> Vec<u64> { o.into_iter().chain(m.iter().cloned()).collect() }
#[inline(never)] pub fn chain_unitk(o: Option<u64>, m: &BTreeMap<u64, ()>) -> Vec<u64> { o.into_iter().chain(m.keys().cloned()).collect() }
#[inline(never)] pub fn set20_chain(s: BTreeSet<[u8; 20]>, o: Option<[u8; 20]>) -> Vec<[u8; 20]> { s.into_iter().chain(o).collect() }
#[inline(never)] pub fn map20_chain(s: BTreeMap<[u8; 20], ()>, o: Option<[u8; 20]>) -> Vec<[u8; 20]> { s.into_keys().chain(o).collect() }
#[inline(never)] pub fn cat_sl(a: &[&[u8]]) -> Vec<u8> { a.concat() }
#[inline(never)] pub fn cat_str(a: &[String]) -> String { a.concat() }
#[inline(never)] pub fn cat_s(a: &[&str]) -> String { a.concat() }
#[inline(never)] pub fn cat_a32(a: &[[u8; 32]]) -> Vec<u8> { a.concat() }
#[inline(never)] pub fn cat_v64(a: &[Vec<u64>]) -> Vec<u64> { a.concat() }
#[inline(never)] pub fn join_sl(a: &[&[u8]], s: &u8) -> Vec<u8> { a.join(s) }
#[inline(never)] pub fn join_str(a: &[String], s: &str) -> String { a.join(s) }
#[inline(never)] pub fn join_s(a: &[&str], s: &str) -> String { a.join(s) }
#[inline(never)] pub fn join_v64(a: &[Vec<u64>], s: &u64) -> Vec<u64> { a.join(s) }
#[inline(never)] pub fn arr_a(a: &[String; 2]) -> [String; 2] { a.clone() }
#[inline(never)] pub fn arr_b(a: &[String; 2]) -> usize { let b = a.clone(); b[0].len() + b[1].len() }
#[inline(never)] pub fn arr_c(a: &[String; 2]) -> Vec<[String; 2]> { vec![a.clone(), a.clone()] }
#[inline(never)] pub fn arr_d(a: &[Vec<u8>; 2]) -> [Vec<u8>; 2] { a.clone() }
#[inline(never)] pub fn arr_e(a: &[Vec<u8>; 2]) -> Vec<[Vec<u8>; 2]> { vec![a.clone(), a.clone()] }
#[inline(never)] pub fn arr_f(a: &[Vec<u8>; 2]) -> usize { let b = a.clone(); b[1].len() }
#[inline(never)] pub fn run_all(n: usize) -> usize {
    let mut k = 0;
    let mut m = BTreeMap::new(); m.insert(n as u64, ());
    let st: BTreeSet<u64> = m.keys().copied().collect();
    k += chain_setc(bb(Some(1)), bb(&st)).len() + chain_unitk(bb(None), bb(&m)).len();
    let s20: BTreeSet<[u8; 20]> = [[n as u8; 20]].into_iter().collect();
    let m20: BTreeMap<[u8; 20], ()> = [([n as u8; 20], ())].into_iter().collect();
    k += set20_chain(bb(s20), bb(Some([1; 20]))).len() + map20_chain(bb(m20), bb(None)).len();
    let x = b"ab".as_slice();
    k += cat_sl(bb(&[x, x])).len() + cat_str(bb(&[n.to_string()])).len() + cat_s(bb(&["a", "b"])).len() + cat_a32(bb(&[[1u8; 32]])).len() + cat_v64(bb(&[vec![1u64]])).len();
    k += join_sl(bb(&[x, x]), bb(&b',')).len() + join_str(bb(&[n.to_string()]), bb(",")).len() + join_s(bb(&["a", "b"]), bb(", ")).len() + join_v64(bb(&[vec![1u64]]), bb(&0)).len();
    let s2 = [n.to_string(), "x".to_string()];
    k += arr_a(bb(&s2))[0].len() + arr_b(bb(&s2)) + arr_c(bb(&s2)).len();
    let v2 = [vec![1u8], vec![n as u8]];
    k += arr_d(bb(&v2))[0].len() + arr_e(bb(&v2)).len() + arr_f(bb(&v2));
    k
}
