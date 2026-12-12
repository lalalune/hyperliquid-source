#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hint::black_box;

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Big { pub a: u64, pub b: String, pub c: Vec<u64>, pub d: Option<u64>, pub e: bool }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C2 { pub a: u64, pub b: u64 }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C3 { pub a: u64, pub b: u64, pub c: u64 }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C4 { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C2b { pub a: u64, pub b: bool }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct C1u32 { pub a: u32 }
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct D1 { pub a: String }
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct D2 { pub a: String, pub b: u64 }
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct D3 { pub a: u64, pub b: Vec<u64> }
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct D4 { pub a: String, pub b: String, pub c: u64 }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EU { #[default] A, B, C }
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ED { A(u64), B(String), C { x: u64 } }
impl Default for ED { fn default() -> Self { ED::A(0) } }
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct A20(pub [u8; 20]);
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NU64(pub u64);

macro_rules! suite {
    ($m:ident, $T:ty) => {
        pub mod $m {
            use super::*;
            #[derive(Serialize, Deserialize, Default)]
            pub struct FlI { pub v: $T }
            #[derive(Serialize, Deserialize, Default)]
            pub struct Fl { pub x: u64, #[serde(flatten)] pub inner: FlI }
            #[derive(Serialize, Deserialize, Default)]
            pub struct Nt(pub $T);
            #[inline(never)]
            pub fn run(raw: &[u8]) {
                let v: $T = Default::default();
                let _ = black_box(rmp_serde::to_vec(black_box(&vec![v.clone()])));
                let _ = black_box(rmp_serde::to_vec_named(black_box(&vec![v.clone()])));
                let _ = black_box(rmp_serde::to_vec(black_box(&VecDeque::from(vec![v.clone()]))));
                let mut m = BTreeMap::new(); m.insert(1u64, v.clone());
                let _ = black_box(rmp_serde::to_vec(black_box(&m)));
                let mut m2 = BTreeMap::new(); m2.insert(String::new(), v.clone());
                let _ = black_box(rmp_serde::to_vec(black_box(&m2)));
                let mut m3 = HashMap::new(); m3.insert(1u64, v.clone());
                let _ = black_box(rmp_serde::to_vec(black_box(&m3)));
                let _ = black_box(rmp_serde::to_vec(black_box(&Some(v.clone()))));
                let _ = black_box(rmp_serde::to_vec(black_box(&Fl::default())));
                let _ = black_box(rmp_serde::to_vec_named(black_box(&Fl::default())));
                let mut s = BTreeSet::new(); s.insert(v.clone());
                let _ = black_box(rmp_serde::to_vec(black_box(&s)));
                let _ = black_box(rmp_serde::from_slice::<Vec<$T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<VecDeque<$T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<BTreeMap<u64, $T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<BTreeMap<String, $T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<HashMap<u64, $T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<Option<$T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<Nt>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<Fl>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<BTreeSet<$T>>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<($T, u64)>(black_box(raw)));
                let _ = black_box(rmp_serde::from_slice::<Box<$T>>(black_box(raw)));
            }
        }
    };
}
suite!(t_u8, u8);
suite!(t_u16, u16);
suite!(t_u32, u32);
suite!(t_u64, u64);
suite!(t_i64, i64);
suite!(t_bool, bool);
suite!(t_u128, u128);
suite!(t_string, String);
suite!(t_vu8, Vec<u8>);
suite!(t_vu64, Vec<u64>);
suite!(t_a20, A20);
suite!(t_nu64, NU64);
suite!(t_pair, (u64, u64));
suite!(t_spair, (String, u64));
suite!(t_ou64, Option<u64>);
suite!(t_ostr, Option<String>);
suite!(t_c2, C2);
suite!(t_c3, C3);
suite!(t_c4, C4);
suite!(t_c2b, C2b);
suite!(t_c1u32, C1u32);
suite!(t_d1, D1);
suite!(t_d2, D2);
suite!(t_d3, D3);
suite!(t_d4, D4);
suite!(t_eu, EU);
suite!(t_ed, ED);
suite!(t_big, Big);

#[inline(never)]
pub fn run_all(raw: &[u8]) {
    t_u8::run(raw); t_u16::run(raw); t_u32::run(raw); t_u64::run(raw); t_i64::run(raw);
    t_bool::run(raw); t_u128::run(raw); t_string::run(raw); t_vu8::run(raw); t_vu64::run(raw);
    t_a20::run(raw); t_nu64::run(raw); t_pair::run(raw); t_spair::run(raw); t_ou64::run(raw);
    t_ostr::run(raw); t_c2::run(raw); t_c3::run(raw); t_c4::run(raw); t_c2b::run(raw);
    t_c1u32::run(raw); t_d1::run(raw); t_d2::run(raw); t_d3::run(raw); t_d4::run(raw);
    t_eu::run(raw); t_ed::run(raw); t_big::run(raw);
}
