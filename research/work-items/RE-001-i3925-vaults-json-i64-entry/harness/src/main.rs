// Clean-room harness for RE-001-i3925-vaults-json-i64-entry (node 115, issue 3925). MIT.
//
// Target: serde_json SerializeMap::serialize_entry<str, i64> for the compact formatter writing into a
// Vec<u8> (Compound::Map arm; serialize_key and format_escaped_str inlined, format_escaped_str_contents,
// Serializer::serialize_i64 and RawVecInner::reserve::do_reserve_and_handle out of line).
// Same harness as the u64 packet with the serialized u64/usize values replaced by i64/isize.
// The extra users below only steer inlining so the shape above appears:
//  - only i64-valued struct fields, so serialize_key<str> has a single caller and is inlined;
//  - collect_str users keep format_escaped_str_contents out of line;
//  - isize / Su sequences give serialize_i64 more callers, so i64::serialize (not serialize_i64) is inlined;
//  - Vec::reserve on several element layouts keeps the elem_layout arguments of do_reserve_and_handle;
//  - codegen-units = 256 (with 16 CGUs the state store and the writer reload are reordered).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;
use serde::Serialize;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Serialize)]
struct S0 {
    #[serde(rename = "equity")] f0: i64,
    #[serde(rename = "lockedUntilTimestamp")] f1: i64,
    #[serde(rename = "amount")] f2: i64,
}
#[derive(Serialize)]
struct S1 {
    #[serde(rename = "lockedUntilTimestamp")] f0: i64,
    #[serde(rename = "amount")] f1: i64,
    #[serde(rename = "time")] f2: i64,
}
#[derive(Serialize)]
struct S2 {
    #[serde(rename = "amount")] f0: i64,
    #[serde(rename = "time")] f1: i64,
    #[serde(rename = "nonce")] f2: i64,
}
#[derive(Serialize)]
struct S3 {
    #[serde(rename = "time")] f0: i64,
    #[serde(rename = "nonce")] f1: i64,
    #[serde(rename = "height")] f2: i64,
}
#[derive(Serialize)]
struct S4 {
    #[serde(rename = "nonce")] f0: i64,
    #[serde(rename = "height")] f1: i64,
    #[serde(rename = "index")] f2: i64,
}
#[derive(Serialize)]
struct S5 {
    #[serde(rename = "height")] f0: i64,
    #[serde(rename = "index")] f1: i64,
    #[serde(rename = "leader")] f2: i64,
}
#[derive(Serialize)]
struct S6 {
    #[serde(rename = "index")] f0: i64,
    #[serde(rename = "leader")] f1: i64,
    #[serde(rename = "maxDistributable")] f2: i64,
}
#[derive(Serialize)]
struct S7 {
    #[serde(rename = "leader")] f0: i64,
    #[serde(rename = "maxDistributable")] f1: i64,
    #[serde(rename = "vaultAddress")] f2: i64,
}
struct Cs(u32);
impl Serialize for Cs {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}
struct Cs2(i64);
impl Serialize for Cs2 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}
struct Su(u32);
impl Serialize for Su {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_i64(self.0 as i64 * 3) }
}
fn grow_u64(n: usize) -> Vec<u64> { let mut v = Vec::new(); for i in 0..n { v.push(i as u64); } v }
fn grow_u32(n: usize) -> Vec<u32> { let mut v = Vec::new(); for i in 0..n { v.push(i as u32); } v }
fn grow_pair(n: usize) -> Vec<(u64, u8)> { let mut v = Vec::new(); for i in 0..n { v.push((i as u64, 1)); } v }
fn res_u64(v: &mut Vec<u64>, n: usize) { v.reserve(n); }
fn res_u32(v: &mut Vec<u32>, n: usize) { v.reserve(n); }
fn res_pair(v: &mut Vec<(u64, u16)>, n: usize) { v.reserve(n); }
fn main() {
    let mut out = Vec::new();
    let v = S0 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S1 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S2 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S3 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S4 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S5 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S6 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    let v = S7 { f0: black_box(1), f1: black_box(2), f2: black_box(3) };
    out.push(serde_json::to_vec(black_box(&v)).unwrap());
    out.push(serde_json::to_vec(black_box(&black_box(7i64))).unwrap());
    out.push(serde_json::to_vec(black_box(&vec![black_box(7i64), 8])).unwrap());
    out.push(serde_json::to_vec(black_box(&Some(black_box(9i64)))).unwrap());
    out.push(serde_json::to_vec(black_box(&(black_box(1i64), black_box(2i64)))).unwrap());
    out.push(serde_json::to_vec(black_box(&[black_box(3i64); 3])).unwrap());
    out.push(serde_json::to_vec(black_box(&Cs(black_box(5)))).unwrap());
    out.push(serde_json::to_vec(black_box(&Cs2(black_box(-5)))).unwrap());
    out.push(serde_json::to_vec(black_box(&black_box(7isize))).unwrap());
    out.push(serde_json::to_vec(black_box(&Su(black_box(5)))).unwrap());
    out.push(serde_json::to_vec(black_box(&[Su(1), Su(2)])).unwrap());
    black_box(grow_u64(black_box(9)));
    black_box(grow_u32(black_box(9)));
    black_box(grow_pair(black_box(9)));
    let mut a = Vec::new(); res_u64(&mut a, black_box(3)); black_box(a);
    let mut b = Vec::new(); res_u32(&mut b, black_box(3)); black_box(b);
    let mut c = Vec::new(); res_pair(&mut c, black_box(3)); black_box(c);
    out.push(serde_json::to_vec(black_box(&vec![black_box(1isize), 2])).unwrap());
    out.push(serde_json::to_vec(black_box(&vec![Su(black_box(1)), Su(2)])).unwrap());
    black_box(out);
}
