// Stand-in for #115 action types serialized as JSON (MIT). Nonce: a derived u64 newtype field, T32: a transparent u32 newtype field, in a pretty-printed struct.
// Newtype variants wrapping structs make serde call TaggedSerializer::serialize_struct;
// struct variants add callers of the tag SerializeMap::serialize_entry in the same CGU.
use serde::Serialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_0 { pub m: std::collections::BTreeMap<String, u64>, pub h: Hx, pub f0: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_1 { pub f0: String, pub f1: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_2 { pub f0: bool, pub f1: Vec<u64>, pub f2: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_3 { pub f0: Vec<u64>, pub f1: u64, pub f2: String, pub f3: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_4 { pub f0: u64, pub nonce: Nonce, pub t32: T32 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_5 { pub f0: String, pub f1: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_6 { pub f0: bool, pub f1: Vec<u64>, pub f2: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_7 { pub f0: Vec<u64>, pub f1: u64, pub f2: String, pub f3: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_8 { pub f0: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_9 { pub f0: String, pub f1: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_10 { pub f0: bool, pub f1: Vec<u64>, pub f2: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_11 { pub f0: Vec<u64>, pub f1: u64, pub f2: String, pub f3: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_12 { pub f0: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_13 { pub f0: String, pub f1: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_14 { pub f0: bool, pub f1: Vec<u64>, pub f2: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_15 { pub f0: Vec<u64>, pub f1: u64, pub f2: String, pub f3: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_16 { pub f0: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_17 { pub f0: String, pub f1: bool }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_18 { pub f0: bool, pub f1: Vec<u64>, pub f2: u64 }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S0_19 { pub f0: Vec<u64>, pub f1: u64, pub f2: String, pub f3: bool }
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum E0 { W0 { g0: u64 }, W1 { g0: String, g1: bool }, W2 { g0: bool, g1: u64, g2: String }, W3 { g0: u64 }, W4 { g0: String, g1: bool }, W5 { g0: bool, g1: u64, g2: String }, W6 { g0: u64 }, W7 { g0: String, g1: bool }, W8 { g0: bool, g1: u64, g2: String }, W9 { g0: u64 }, W10 { g0: String, g1: bool }, W11 { g0: bool, g1: u64, g2: String }, W12 { g0: u64 }, W13 { g0: String, g1: bool }, W14 { g0: bool, g1: u64, g2: String }, W15 { g0: u64 }, W16 { g0: String, g1: bool }, W17 { g0: bool, g1: u64, g2: String }, W18 { g0: u64 }, W19 { g0: String, g1: bool }, V0(S0_0), V1(S0_1), V2(S0_2), V3(S0_3), V4(S0_4), V5(S0_5), V6(S0_6), V7(S0_7), V8(S0_8), V9(S0_9), V10(S0_10), V11(S0_11), V12(S0_12), V13(S0_13), V14(S0_14), V15(S0_15), V16(S0_16), V17(S0_17), V18(S0_18), V19(S0_19) }
#[inline(never)]
pub fn ser0(x: &E0) -> Vec<u8> { serde_json::to_vec(x).unwrap() }
#[inline(never)]
pub fn serp0(x: &E0) -> Vec<u8> { serde_json::to_vec_pretty(x).unwrap() }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_0 { pub f0: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_1 { pub c: char, pub h: Hx, pub f0: bool, pub f1: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_2 { pub f0: Vec<u64>, pub f1: u64, pub f2: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_3 { pub f0: u64, pub f1: String, pub f2: bool, pub f3: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_4 { pub f0: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_5 { pub f0: bool, pub f1: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_6 { pub f0: Vec<u64>, pub f1: u64, pub f2: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_7 { pub f0: u64, pub f1: String, pub f2: bool, pub f3: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_8 { pub f0: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_9 { pub f0: bool, pub f1: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_10 { pub f0: Vec<u64>, pub f1: u64, pub f2: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_11 { pub f0: u64, pub f1: String, pub f2: bool, pub f3: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_12 { pub f0: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_13 { pub f0: bool, pub f1: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_14 { pub f0: Vec<u64>, pub f1: u64, pub f2: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_15 { pub f0: u64, pub f1: String, pub f2: bool, pub f3: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_16 { pub f0: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_17 { pub f0: bool, pub f1: Vec<u64> }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_18 { pub f0: Vec<u64>, pub f1: u64, pub f2: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct S1_19 { pub f0: u64, pub f1: String, pub f2: bool, pub f3: Vec<u64> }
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum E1 { W0 { g0: u64 }, W1 { g0: String, g1: bool }, W2 { g0: bool, g1: u64, g2: String }, W3 { g0: u64 }, W4 { g0: String, g1: bool }, W5 { g0: bool, g1: u64, g2: String }, W6 { g0: u64 }, W7 { g0: String, g1: bool }, W8 { g0: bool, g1: u64, g2: String }, W9 { g0: u64 }, W10 { g0: String, g1: bool }, W11 { g0: bool, g1: u64, g2: String }, W12 { g0: u64 }, W13 { g0: String, g1: bool }, W14 { g0: bool, g1: u64, g2: String }, W15 { g0: u64 }, W16 { g0: String, g1: bool }, W17 { g0: bool, g1: u64, g2: String }, W18 { g0: u64 }, W19 { g0: String, g1: bool }, V0(S1_0), V1(S1_1), V2(S1_2), V3(S1_3), V4(S1_4), V5(S1_5), V6(S1_6), V7(S1_7), V8(S1_8), V9(S1_9), V10(S1_10), V11(S1_11), V12(S1_12), V13(S1_13), V14(S1_14), V15(S1_15), V16(S1_16), V17(S1_17), V18(S1_18), V19(S1_19) }
#[inline(never)]
pub fn ser1(x: &E1) -> Vec<u8> { serde_json::to_vec(x).unwrap() }
#[inline(never)]
pub fn serp1(x: &E1) -> Vec<u8> { serde_json::to_vec_pretty(x).unwrap() }

#[derive(Serialize)]
pub struct Nonce(pub u64);
#[derive(Serialize)]
#[serde(transparent)]
pub struct T32(pub u32);
pub struct Hx(pub u64);
impl Serialize for Hx {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("0x{:x}", self.0)) }
}

fn main() {
    // Other element layouts keep RawVecInner::reserve::do_reserve_and_handle generic over the layout, as in #115.
    let mut w: Vec<u64> = black_box(Vec::new()); w.push(black_box(7)); w.reserve(black_box(9)); black_box(&w);
    let mut w2: Vec<[u32; 3]> = black_box(Vec::new()); w2.push(black_box([1, 2, 3])); w2.reserve(black_box(9)); black_box(&w2);
    let e0: Option<E0> = black_box(None);
    if let Some(x) = &e0 { black_box(ser0(x)); black_box(serp0(x)); }
    let e1: Option<E1> = black_box(None);
    if let Some(x) = &e1 { black_box(ser1(x)); black_box(serp1(x)); }
}
