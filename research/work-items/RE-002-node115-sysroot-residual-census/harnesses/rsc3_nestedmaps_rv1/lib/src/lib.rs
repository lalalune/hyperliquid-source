#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[inline(never)] pub fn c_sf(v: Vec<(String, f64)>) -> BTreeMap<String, f64> { v.into_iter().collect() }
#[inline(never)] pub fn c_vf(v: Vec<(Vec<u8>, f64)>) -> BTreeMap<Vec<u8>, f64> { v.into_iter().collect() }
#[inline(never)] pub fn c_su(v: Vec<(String, u64)>) -> BTreeMap<String, u64> { v.into_iter().collect() }
#[inline(never)] pub fn c_si(v: Vec<(String, i64)>) -> BTreeMap<String, i64> { v.into_iter().collect() }

pub fn run_all(n: usize) -> usize {
    let mut acc = 0;
    let mut a: Vec<(String, f64)> = Vec::new();
    let mut b: Vec<(Vec<u8>, f64)> = Vec::new();
    let mut c: Vec<(String, u64)> = Vec::new();
    let mut d: Vec<(String, i64)> = Vec::new();
    for i in 0..n {
        let k = i.to_string();
        a.push((k.clone(), i as f64));
        b.push((k.clone().into_bytes(), i as f64));
        c.push((k.clone(), i as u64));
        d.push((k, i as i64));
    }
    acc += c_sf(black_box(a)).len();
    acc += c_vf(black_box(b)).len();
    acc += c_su(black_box(c)).len();
    acc += c_si(black_box(d)).len();
    acc
}
