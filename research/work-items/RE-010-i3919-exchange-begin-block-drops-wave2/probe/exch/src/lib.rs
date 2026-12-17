//! RE-010 probe (MIT) for five exchange begin-block drop functions in node #115 0x2bdf8f0.
//! Type names are inferred; only sizes, alignments, niches and drop structure are
//! fixed by the target bytes. Element and value types stand in for unknown ones of
//! the same size and alignment.
extern crate base;
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub enum Store {
    Small(VecDeque<([u8; 20], NaiveDateTime)>),
    Large(BTreeMap<[u8; 20], NaiveDateTime>),
}
pub enum Set21 {
    Small(VecDeque<([u8; 20], u8)>),
    Large(BTreeSet<[u8; 20]>),
}
pub struct Pair16 { pub a: Vec<(u64, u64)>, pub b: Vec<(u64, u64)> }
/// 104-byte map value. Drop order and offsets follow 0x243a410: three Vec with 16-byte
/// elements at +0/+0x18/+0x30, an 8-byte plain field at +0x48, Vec<String> at +0x50.
/// The nesting reproduces that placement (a flat struct moves the u64 last).
pub struct Inner104 { pub a: Vec<(u64, u64)>, pub b: Vec<(u64, u64)>, pub c: Vec<(u64, u64)>, pub x: u64 }
pub struct E104 { pub inner: Inner104, pub d: Vec<String> }
pub enum Store112 {
    Small(VecDeque<(u64, E104)>),
    Large(BTreeMap<u64, E104>),
}
#[unsafe(no_mangle)]
pub fn drop_opt_store(x: Box<Option<Store>>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_set21(x: Box<Set21>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_pair16(x: Box<Pair16>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_s112(x: Box<Store112>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn drop_map_0(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map_1(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map_2(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map_3(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map104_0(x: BTreeMap<u64, E104>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map104_1(x: BTreeMap<u64, E104>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn drop_map104_2(x: BTreeMap<u64, E104>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
