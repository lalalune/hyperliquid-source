#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box as bb;
#[inline(never)] pub fn concat_u8(a: &[Vec<u8>]) -> Vec<u8> { a.concat() }
#[inline(never)] pub fn join_u8(a: &[Vec<u8>], s: &u8) -> Vec<u8> { a.join(s) }
#[inline(never)] pub fn join_u8s(a: &[Vec<u8>], s: &[u8]) -> Vec<u8> { a.join(s) }
#[inline(never)] pub fn arr_s2(a: &[String; 2]) -> [String; 2] { a.clone() }
#[inline(never)] pub fn arr_v2(a: &[Vec<u8>; 2]) -> [Vec<u8>; 2] { a.clone() }
#[inline(never)] pub fn arr_s3(a: &[String; 3]) -> [String; 3] { a.clone() }
#[inline(never)] pub fn flat32(v: Vec<[u8; 32]>) -> Vec<u8> { v.into_iter().flatten().collect() }
#[inline(never)] pub fn flat20(v: Vec<[u8; 20]>) -> Vec<u8> { v.into_iter().flatten().collect() }
#[inline(never)] pub fn flat32r(v: &Vec<[u8; 32]>) -> Vec<u8> { v.iter().flatten().copied().collect() }
#[inline(never)] pub fn chain_keys(o: Option<u64>, m: &BTreeMap<u64, u64>) -> Vec<u64> { o.into_iter().chain(m.keys().copied()).collect() }
#[inline(never)] pub fn chain_keysc(o: Option<u64>, m: &BTreeMap<u64, u64>) -> Vec<u64> { o.into_iter().chain(m.keys().cloned()).collect() }
#[inline(never)] pub fn chain_vals(o: Option<u64>, m: &BTreeMap<u64, u64>) -> Vec<u64> { o.into_iter().chain(m.values().copied()).collect() }
#[inline(never)] pub fn chain_set(o: Option<u64>, m: &BTreeSet<u64>) -> Vec<u64> { o.into_iter().chain(m.iter().copied()).collect() }
#[inline(never)] pub fn rep_u8(s: &[u8], n: usize) -> Vec<u8> { s.repeat(n) }
#[inline(never)] pub fn rep_str(s: &str, n: usize) -> String { s.repeat(n) }
#[inline(never)] pub fn contains_a(h: &str, n: &str) -> bool { h.contains(n) }
#[inline(never)] pub fn contains_b(h: &String, n: &str) -> bool { h.contains(n) || h.contains("zz") }
#[inline(never)] pub fn run_all(n: usize) -> usize {
    let v = vec![vec![n as u8]; n];
    let mut k = concat_u8(&v).len() + join_u8(&v, &b',').len() + join_u8s(&v, b", ").len();
    let s = [n.to_string(), "x".to_string()];
    k += arr_s2(bb(&s))[0].len();
    k += arr_v2(bb(&[vec![1u8], vec![2u8]]))[1].len();
    k += arr_s3(bb(&[n.to_string(), "y".to_string(), "z".to_string()]))[2].len();
    k += flat32(bb(vec![[n as u8; 32]; n])).len() + flat20(bb(vec![[n as u8; 20]; n])).len() + flat32r(bb(&vec![[1u8; 32]; n])).len();
    let mut m = BTreeMap::new(); m.insert(n as u64, 1u64);
    let st: BTreeSet<u64> = m.keys().copied().collect();
    k += chain_keys(bb(Some(1)), bb(&m)).len() + chain_keysc(bb(None), bb(&m)).len() + chain_vals(bb(Some(2)), bb(&m)).len() + chain_set(bb(Some(3)), bb(&st)).len();
    k += rep_u8(bb(b"ab"), n).len() + rep_str(bb("ab"), n).len();
    k += contains_a(bb("abc"), bb("b")) as usize + contains_b(bb(&"abc".to_string()), bb("c")) as usize;
    k
}
