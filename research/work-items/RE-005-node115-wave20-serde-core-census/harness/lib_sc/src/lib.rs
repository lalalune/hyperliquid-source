#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, non_snake_case)]

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hint::black_box;
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128};

/// Single-variant enum: same layout as `T`; derived deserialization keeps the
/// field visitor's `visit_u8` out of line (direct call) as in node #115.
#[derive(Deserialize)] pub enum L1<T> { V(T) }

#[derive(Deserialize)] pub enum E2 { V0, V1 }
#[derive(Deserialize)] pub enum E3 { V0, V1, V2 }
#[derive(Deserialize)] pub enum E4 { V0, V1, V2, V3 }
#[derive(Deserialize)] pub enum E5 { V0, V1, V2, V3, V4 }
#[derive(Deserialize)] pub enum E6 { V0, V1, V2, V3, V4, V5 }
#[derive(Deserialize)] pub enum E7 { V0, V1, V2, V3, V4, V5, V6 }
#[derive(Deserialize)] pub enum E8 { V0, V1, V2, V3, V4, V5, V6, V7 }
#[derive(Deserialize)] pub enum E9 { V0, V1, V2, V3, V4, V5, V6, V7, V8 }
#[derive(Deserialize)] pub enum E10 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9 }
#[derive(Deserialize)] pub enum E11 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10 }
#[derive(Deserialize)] pub enum E12 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11 }
#[derive(Deserialize)] pub struct S1<A> { a: A }
#[derive(Deserialize)] pub struct S2<A, B> { a: A, b: B }
#[derive(Deserialize)] pub struct S3<A, B, C> { a: A, b: B, c: C }
#[derive(Deserialize)] pub struct T4<A, B, C, D>(A, B, C, D);
macro_rules! run { ($raw:ident; $($t:ty),* $(,)?) => { $( black_box(rmp_serde::from_slice::<$t>(black_box($raw)).is_ok()); )* }; }
pub fn run_all(raw: &[u8]) {
    run!(raw; (L1<(u64, u32)>, L1<u64>), (L1<[u8; 20]>, L1<[u64; 3]>), (L1<[u8; 20]>, L1<[u64; 4]>), (L1<bool>, BTreeMap<u64, u64>), (L1<i64>, L1<(Option<String>, Option<String>)>), (L1<i64>, L1<(Option<String>, u64)>), (L1<i64>, L1<(Option<String>, u64, u64)>), (L1<u64>, L1<NonZeroU64>), (L1<u64>, L1<String>), (L1<u64>, L1<[u64; 3]>), (L1<u64>, L1<[u64; 4]>), (L1<u64>, L1<[u64; 6]>));
    run!(raw; (L1<u64>, Option<bool>), (L1<u64>, f64), (Option<u64>, Option<u64>), (String, Option<String>), (String, Option<bool>), (String, u8), ([u8; 20], L1<(Option<String>, u64)>), ([u8; 20], L1<(Option<String>, u64, u64)>), ([u8; 20], L1<(Vec<u64>, u64)>), ([u8; 20], L1<(u64, E2)>), ([u8; 20], L1<Option<(bool, [u8; 20])>>), ([u8; 20], L1<Option<(u64, bool)>>));
    run!(raw; ([u8; 20], L1<u64>), ([u8; 20], Option<bool>), ([u8; 20], Option<u64>), ([u8; 20], Vec<u64>), ([u8; 20], [u8; 20]), ([u8; 20], f64), ([u8; 20], i64), ([u8; 32], Option<bool>), S1<L1<(Option<String>, u64)>>, S1<L1<(Vec<u8>, HashMap<u64, u64>)>>, S1<L1<Box<u8>>>, S1<i64>);
    run!(raw; S2<L1<E3>, Vec<u64>>, S2<L1<bool>, L1<(Option<String>, u64)>>, S2<L1<f64>, L1<f64>>, S2<L1<i32>, L1<i64>>, S2<L1<i64>, L1<(Option<String>, u64)>>, S2<L1<u64>, L1<NonZeroU64>>, S2<L1<u64>, L1<String>>, S2<L1<u64>, L1<u64>>, S2<L1<u64>, Option<bool>>, S2<L1<u64>, i64>, S2<Option<bool>, L1<u64>>, S2<Vec<u8>, L1<(Option<String>, u64)>>);
    run!(raw; S2<f64, L1<E3>>, S2<f64, L1<u64>>, S2<f64, f64>, S2<i64, L1<u64>>, S3<L1<E3>, L1<u64>, Option<String>>, S3<L1<u64>, L1<u64>, L1<u64>>, S3<L1<u64>, Option<bool>, L1<u64>>, T4<L1<([u8; 20], bool, bool)>, L1<([u8; 20], bool, bool)>, L1<([u8; 20], bool, bool)>, L1<([u8; 20], bool, bool)>>, T4<L1<(i64, Option<bool>)>, L1<(i64, Option<bool>)>, L1<(i64, Option<bool>)>, L1<(i64, Option<bool>)>>, T4<L1<E5>, L1<E5>, L1<E5>, L1<E5>>, T4<L1<E6>, L1<E6>, L1<E6>, L1<E6>>, T4<L1<NonZeroU64>, L1<NonZeroU64>, L1<NonZeroU64>, L1<NonZeroU64>>);
    run!(raw; T4<L1<NonZeroU8>, L1<NonZeroU8>, L1<NonZeroU8>, L1<NonZeroU8>>, T4<L1<Option<Option<bool>>>, L1<Option<Option<bool>>>, L1<Option<Option<bool>>>, L1<Option<Option<bool>>>>, T4<L1<Option<bool>>, L1<Option<bool>>, L1<Option<bool>>, L1<Option<bool>>>, T4<L1<Option<f64>>, L1<Option<f64>>, L1<Option<f64>>, L1<Option<f64>>>, T4<L1<Vec<u8>>, L1<Vec<u8>>, L1<Vec<u8>>, L1<Vec<u8>>>, T4<L1<[u8; 8]>, L1<[u8; 8]>, L1<[u8; 8]>, L1<[u8; 8]>>, T4<L1<f64>, L1<f64>, L1<f64>, L1<f64>>, Vec<L1<([u8; 20], bool, bool)>>, Vec<L1<(f64, f64)>>, Vec<L1<(i64, Option<bool>)>>);
}

