//! Instantiates serde's writer of a buffered value (`Content`) for rmp-serde and serde_json.
//!
//! serde buffers a value when an enum with `#[serde(tag = "type")]` holds a variant whose payload is another enum
//! with tuple or struct variants. The types below only bring those generics in; they are not types of the node.
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod wire {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Row { pub a: u64, pub b: String, pub c: bool }
    #[derive(Serialize)]
    pub enum Inner { Pair(Row, u64), Named { a: Row, b: bool }, One(Row), Unit }
    #[derive(Serialize)]
    #[serde(tag = "type")]
    pub enum Tagged { Inner(Inner), Row(Row) }
}
/// Records with floats: more callers of the float writers.
pub mod rates {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Rate { pub a: f64, pub b: f64, pub c: u64 }
    #[derive(Serialize)]
    pub struct Tier { pub rates: Vec<Rate>, pub x: f64, pub y: i64 }
    #[derive(Serialize)]
    pub struct Small { pub x: f32, pub y: f32 }
}

/// Modules of a chosen size that share nothing with serde. rustc merges codegen units by size, so they decide which
/// library modules share a unit (see README, "Codegen units"). They do nothing else.
macro_rules! step { ($w:ident $($k:literal)*) => { $($w[$k] = $w[$k].wrapping_mul($w[($k + 7) & 15] | 1).rotate_left($k) ^ $w[($k + 3) & 15];)* } }
macro_rules! bulk {
    ($m:ident: $($n:ident)*) => { pub mod $m {
        $(#[inline(never)] pub fn $n(w: &mut [u64; 16]) { w[0] ^= line!() as u64; step!(w 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15); })*
        pub const ALL: &[fn(&mut [u64; 16])] = &[$($n),*];
    } };
}
bulk!(bulk0: f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 f23 f24 f25 f26 f27 f28 f29 f30 f31 f32 f33 f34);
bulk!(bulk1: f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19 f20 f21 f22 f23 f24 f25 f26 f27 f28 f29 f30 f31);
bulk!(bulk2: f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18 f19);
bulk!(bulk3: f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 f10 f11 f12 f13 f14 f15 f16 f17 f18);
fn named<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(v) }
fn json<T: Serialize>(v: &T) -> serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(v) }
macro_rules! both { ($($t:ty),*) => { $(
    black_box(named::<$t> as fn(&_) -> _);
    black_box(json::<$t> as fn(&_) -> _);
)* } }
fn main() {
    black_box([bulk0::ALL, bulk1::ALL, bulk2::ALL, bulk3::ALL]);
    both!(wire::Tagged);
    both!(rates::Tier, rates::Rate);
    both!(rates::Small);
    // Without these, rmp's `encode` and `encode::uint` modules have equal sizes and rustc orders them by a name hash.
    black_box(rmp::encode::write_u16::<std::io::Sink> as fn(_, _) -> _);
    black_box(rmp::encode::write_u32::<std::io::Sink> as fn(_, _) -> _);
}
