//! RE-010 probe (MIT) for two exchange begin-block drop functions in node #115 0x2bdf8f0:
//! drop_in_place of a begin-block state struct (0x2ca0220) and of its trailing fields (0x2c9ff60).
//! Store is the prune timestamp store of RE-010-i3919-exchange-prune-retain-callees. Store88 and
//! the 16-byte Vec elements are stand-ins of the same size and alignment without drop glue.
extern crate base;
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, VecDeque};
pub enum Store {
    Small(VecDeque<([u8; 20], NaiveDateTime)>),
    Large(BTreeMap<[u8; 20], NaiveDateTime>),
}
pub enum Store88 {
    Small(VecDeque<(u64, [u64; 10])>),
    Large(BTreeMap<u64, [u64; 10]>),
}
pub struct Rest { pub a: Vec<(u64, u64)>, pub b: Vec<(u64, u64)>, pub opt: Option<Store> }
pub struct S { pub s88: Store88, pub rest: Rest }
#[unsafe(no_mangle)]
pub fn drop_s(x: Box<S>) -> Box<dyn std::any::Any> { x }
#[unsafe(no_mangle)]
pub fn dm0(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn dk0(x: BTreeMap<u64, [u64; 10]>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn dm1(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn dk1(x: BTreeMap<u64, [u64; 10]>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn dm2(x: BTreeMap<[u8; 20], NaiveDateTime>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
#[unsafe(no_mangle)]
pub fn dk2(x: BTreeMap<u64, [u64; 10]>, y: u64) -> u64 { drop(x); std::hint::black_box(y) }
