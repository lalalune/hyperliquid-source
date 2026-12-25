#![forbid(unsafe_code)]
//! rmp-serde 1.3.0 writer of SetGlobalOracleKindMap, a derived newtype over a pair of optional decimal strings, compared
//! with node #115 (0x2274810 and its copy 0x419a340). Independently written stand-in types; MIT.
//!
//! The element types E0..E7 only give rmp's `write_array_len`, `write_str` and `Tuple::end` more users so that they stay
//! separate functions, as they do in #115. `grow64` gives `RawVec` reserve users with other element sizes, so the
//! reserve helpers keep their size and alignment arguments.
use serde::Serialize;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Serialize)]
pub struct DecimalString(pub String);

#[derive(Serialize)]
pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<OtherPx>));
#[derive(Serialize)]
pub struct OtherPx(pub String);

#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

#[derive(Serialize)]
pub struct E0 {
    pub s: Vec<(String, u64)>,
    pub t: Vec<(String, u64, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E1 {
    pub s: Vec<(u64, String)>,
    pub t: Vec<(u64, String, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E2 {
    pub s: Vec<(String, String)>,
    pub t: Vec<(String, String, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E3 {
    pub s: Vec<(u32, String)>,
    pub t: Vec<(u32, String, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E4 {
    pub s: Vec<(String, u8)>,
    pub t: Vec<(String, u8, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E5 {
    pub s: Vec<(i64, String)>,
    pub t: Vec<(i64, String, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E6 {
    pub s: Vec<(String, bool)>,
    pub t: Vec<(String, bool, u8)>,
    pub n: String,
    pub v: Vec<String>,
}
#[derive(Serialize)]
pub struct E7 {
    pub s: Vec<(u16, String)>,
    pub t: Vec<(u16, String, u8)>,
    pub n: String,
    pub v: Vec<String>,
}

#[inline(never)]
fn emit<T: Serialize>(x: &T) -> usize {
    rmp_serde::to_vec(black_box(x)).unwrap().len() + rmp_serde::to_vec_named(black_box(x)).unwrap().len()
}

#[inline(never)]
fn grow64(n: usize) -> usize {
    let mut v: Vec<u64> = Vec::new();
    v.reserve(black_box(n));
    v.push(n as u64);
    let mut w: Vec<[u64; 3]> = Vec::new();
    w.reserve(black_box(n + 1));
    w.push([1, 2, 3]);
    v.len() + w.len()
}

fn main() {
    black_box(grow64(black_box(3)));
    black_box(emit::<E0> as fn(&E0) -> usize);
    black_box(emit::<E1> as fn(&E1) -> usize);
    black_box(emit::<E2> as fn(&E2) -> usize);
    black_box(emit::<E3> as fn(&E3) -> usize);
    black_box(emit::<E4> as fn(&E4) -> usize);
    black_box(emit::<E5> as fn(&E5) -> usize);
    black_box(emit::<E6> as fn(&E6) -> usize);
    black_box(emit::<E7> as fn(&E7) -> usize);

    let n = std::env::args().count();
    let mk = |i: usize| if i % 2 == 0 { None } else { Some(DecimalString(i.to_string())) };
    let a = SetGlobalAction {
        pxs: UnvalidatedCollection((0..n).map(|i| SetGlobalOracleKindMap((mk(i), mk(i + 1).map(|d| OtherPx(d.0))))).collect()),
        usdt_usdc_px: mk(n),
        native_px: mk(n + 1),
    };
    println!("{}", emit(&a));
}
