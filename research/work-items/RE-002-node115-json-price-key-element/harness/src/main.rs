//! The element writer of a price source key through serde_json 1.0.154's PrettyFormatter. The program is compiled, never run.
//! `f0`, `f1` and `kinds::heavy` are plain statements that weigh on their codegen unit; `other` and `rows` are further users of library functions.
#![allow(dead_code)]
use serde::{ser::SerializeSeq, Serialize};
use serde_json::ser::{Compound, PrettyFormatter};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
macro_rules! w1 { ($x:ident) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); } }
macro_rules! w2 { ($x:ident) => { w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); } }
macro_rules! w3 { ($x:ident) => { w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); } }
macro_rules! weight { ($name:ident) => { #[inline(never)] pub fn $name(x: u64) { use std::hint::black_box; w3!(x); w3!(x); w3!(x); w3!(x); } } }
mod keys;
mod kinds;
mod other;
mod rows;
mod f0 { weight!(heavy); }
mod f1 { weight!(heavy); }
use keys::*;
use other::*;
use rows::*;

type Ps<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;

#[inline(never)] fn pretty<T: Serialize>(x: &T, s: &mut Ps<'_>) -> serde_json::Result<()> { x.serialize(s) }
#[inline(never)] fn compact<T: Serialize>(x: &T) -> serde_json::Result<Vec<u8>> { serde_json::to_vec(x) }
macro_rules! whole { ($($t:ty;)*) => { $( black_box(pretty::<$t> as fn(&$t, &mut Ps<'_>) -> _); )* } }

fn main() {
    // Address taken: these two are not local to the unit of the key writer.
    black_box(<P<'static> as SerializeSeq>::serialize_element::<AssetId> as *const ());
    black_box(<AssetId as Serialize>::serialize::<&'static mut Ps<'static>> as *const ());
    whole! { Map<PriceKey, u64>; Map<PriceKey, Numbers>; Map<PriceKey, Row>; Vec<OtherKey>; Vec<Row>; Vec<Stamps>; }
    black_box(compact::<Vec<Stamps>> as fn(&Vec<Stamps>) -> _);
    f0::heavy(black_box(1));
    f1::heavy(black_box(1));
    kinds::heavy(black_box(1));
}
