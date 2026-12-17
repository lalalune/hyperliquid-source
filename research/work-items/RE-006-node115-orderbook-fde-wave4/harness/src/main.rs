#![forbid(unsafe_code)]
#![allow(non_snake_case)]

pub mod bool_owner {
    use serde::Serialize;
    #[derive(Serialize)] pub struct BB1 { pub a: bool, pub b: bool, pub c: bool, pub d: bool }
    #[derive(Serialize)] pub struct BB2 { pub a: bool, pub b: bool, pub c: bool, pub d: bool, pub e: bool }
    #[derive(Serialize)] pub struct BB3 { pub a: bool, pub b: bool, pub c: bool, pub d: bool, pub e: bool, pub f: bool }
    #[inline(never)]
    pub fn run_bools(x: bool) -> usize {
        let b1 = std::hint::black_box(BB1 { a: x, b: !x, c: x, d: !x });
        let b2 = std::hint::black_box(BB2 { a: x, b: !x, c: x, d: !x, e: x });
        let b3 = std::hint::black_box(BB3 { a: x, b: !x, c: x, d: !x, e: x, f: !x });
        let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        b1.serialize(&mut s).unwrap();
        b2.serialize(&mut s).unwrap();
        b3.serialize(&mut s).unwrap();
        let mut n = s.into_inner().len()
            + rmp_serde::to_vec_named(&b1).unwrap().len()
            + rmp_serde::to_vec_named(&b2).unwrap().len()
            + rmp_serde::to_vec_named(&b3).unwrap().len()
            + rmp_serde::to_vec(&b1).unwrap().len()
            + rmp_serde::to_vec(&b2).unwrap().len()
            + rmp_serde::to_vec(&b3).unwrap().len();
                type OwnSeB = rmp_serde::Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
        type BrwSeB<'a> = rmp_serde::Serializer<&'a mut Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
        let f_sb1: fn(&'static mut OwnSeB, bool) -> Result<(), rmp_serde::encode::Error> = <&'static mut OwnSeB as serde::Serializer>::serialize_bool;
        let f_sb2: fn(&'static mut BrwSeB<'static>, bool) -> Result<(), rmp_serde::encode::Error> = <&'static mut BrwSeB<'static> as serde::Serializer>::serialize_bool;
        std::hint::black_box((f_sb1, f_sb2));
        let mut w1 = Vec::new();
        for m in std::hint::black_box([rmp::Marker::True, rmp::Marker::False, rmp::Marker::Null, rmp::Marker::FixPos(1), rmp::Marker::FixStr(2), rmp::Marker::FixArray(3), rmp::Marker::FixMap(4), rmp::Marker::U8, rmp::Marker::U16, rmp::Marker::U32, rmp::Marker::U64]) {
            n += m.to_u8() as usize;
            let _ = rmp::encode::write_bool(&mut w1, std::hint::black_box(x));
        }
        n + w1.len()
    }
}
use orderbook_rmp_wave4::*;
use serde::{Serialize, Serializer};
use std::num::NonZeroU64;

pub mod others {
    use serde::Serialize;
    #[derive(Clone, Debug, Serialize)] pub struct A { pub x: f64, pub y: f64, pub z: f64 }
    #[derive(Clone, Debug, Serialize)] pub struct B { pub name: String, pub v: f64, pub w: u64 }
    #[derive(Clone, Debug, Serialize)] pub struct C { pub p: f64, pub q: Vec<f64>, pub r: bool }
    #[derive(Clone, Debug, Serialize)] pub struct D { pub a: A, pub b: B, pub c: C, pub s: f64 }
    #[derive(Clone, Debug, Serialize)] pub struct E { pub l: Vec<A>, pub m: f64, pub n: String }
    #[derive(Clone, Debug, Serialize)] pub struct F { pub alpha: u64, pub beta: u64, pub gamma: u64, pub delta: u64, pub epsilon: u64, pub zeta: u64 }
    #[derive(Clone, Debug, Serialize)] pub struct G { pub field_one: u64, pub field_two: u64, pub field_three: u64, pub field_four: u64, pub field_five: u64, pub field_six: u64 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B1 { pub a1: u64, pub b1: String, pub c1: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B2 { pub a2: u64, pub b2: String, pub c2: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B3 { pub a3: u64, pub b3: String, pub c3: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B4 { pub a4: u64, pub b4: String, pub c4: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B5 { pub a5: u64, pub b5: String, pub c5: u32 }
    #[derive(Clone, Debug, Serialize, Default)] pub struct B6 { pub a6: u64, pub b6: String, pub c6: u32 }
}

#[inline(never)]
pub fn ser_rmp_named<T: Serialize>(v: &T) -> Vec<u8> { rmp_serde::to_vec_named(v).unwrap() }
#[inline(never)]
pub fn ser_rmp_compact<T: Serialize>(v: &T) -> Vec<u8> { rmp_serde::to_vec(v).unwrap() }
#[inline(never)]
pub fn ser_rmp_owned<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()
}

fn main() {
    use others::*;
    eprintln!("TwapSpec: a={:#x} z={:#x} d={:#x} sp={:#x} r={:#x} R={:#x} s={:#x} sz={:#x}",
        std::mem::offset_of!(TwapSpec, a), std::mem::offset_of!(TwapSpec, z),
        std::mem::offset_of!(TwapSpec, d), std::mem::offset_of!(TwapSpec, sp),
        std::mem::offset_of!(TwapSpec, r), std::mem::offset_of!(TwapSpec, R),
        std::mem::offset_of!(TwapSpec, s), std::mem::size_of::<TwapSpec>());
    eprintln!("TwapState: s={:#x} t={:#x} e={:#x} E={:#x} S={:#x} n={:#x} u={:#x} sz={:#x}",
        std::mem::offset_of!(TwapState, s), std::mem::offset_of!(TwapState, t),
        std::mem::offset_of!(TwapState, e), std::mem::offset_of!(TwapState, E),
        std::mem::offset_of!(TwapState, S), std::mem::offset_of!(TwapState, n),
        std::mem::offset_of!(TwapState, u), std::mem::size_of::<TwapState>());
    eprintln!("TwapOrder: t={:#x} s={:#x} T={:#x} u={:#x} sz={:#x}",
        std::mem::offset_of!(TwapOrder, t), std::mem::offset_of!(TwapOrder, s),
        std::mem::offset_of!(TwapOrder, T), std::mem::offset_of!(TwapOrder, u),
        std::mem::size_of::<TwapOrder>());

    let a = A { x: 1.0, y: 2.0, z: 3.0 };
    let b = B { name: String::from("b"), v: 1.0, w: 2 };
    let c = C { p: 1.0, q: vec![1.0], r: true };
    let d = std::hint::black_box(D { a: a.clone(), b: b.clone(), c: c.clone(), s: 4.0 });
    let e = std::hint::black_box(E { l: vec![a], m: 1.0, n: String::new() });
    let f = std::hint::black_box(F { alpha: 1, beta: 2, gamma: 3, delta: 4, epsilon: 5, zeta: 6 });
    let g = std::hint::black_box(G { field_one: 1, field_two: 2, field_three: 3, field_four: 4, field_five: 5, field_six: 6 });
    let mut bm = std::collections::BTreeMap::new(); bm.insert(1u64, 2u64);
    let ts = std::hint::black_box(TwapState {
        u: Address([1; 20]),
        s: TwapSpec { r: true, R: false, a: 2, s: Side::Bid, z: 3, d: 4.0, sp: NonZeroU64::new(5) },
        t: 6, n: Time([7, 8, 9]), e: 10, E: ExecNtl(11), S: ExecSz(12),
    });
    let to = std::hint::black_box(TwapOrder {
        u: Address([1; 20]),
        t: TwapInner { a: true, p: 2 },
        s: TwapSpec { r: true, R: false, a: 2, s: Side::Ask, z: 3, d: 4.0, sp: NonZeroU64::new(5) },
        T: 9,
    });
    let mut n = ser_rmp_named(&d).len() + ser_rmp_compact(&d).len()
        + ser_rmp_named(&e).len() + ser_rmp_compact(&e).len()
        + ser_rmp_named(&f).len() + ser_rmp_compact(&f).len()
        + ser_rmp_named(&g).len() + ser_rmp_compact(&g).len()
        + ser_rmp_named(&B1::default()).len() + ser_rmp_compact(&B1::default()).len()
        + ser_rmp_named(&B2::default()).len() + ser_rmp_compact(&B2::default()).len()
        + ser_rmp_named(&B3::default()).len() + ser_rmp_compact(&B3::default()).len()
        + ser_rmp_named(&B4::default()).len() + ser_rmp_compact(&B4::default()).len()
        + ser_rmp_named(&B5::default()).len() + ser_rmp_compact(&B5::default()).len()
        + ser_rmp_named(&B6::default()).len() + ser_rmp_compact(&B6::default()).len()
        + ser_rmp_named(std::hint::black_box(&bm)).len() + ser_rmp_compact(std::hint::black_box(&vec![1u64, 2])).len()
        + ser_rmp_named(&ProbeU64).len() + ser_rmp_owned(&ProbeU64).len() + ser_rmp_named(&ts).len() + ser_rmp_compact(&ts).len() + ser_rmp_owned(&ts).len()
        + ser_rmp_named(&to).len() + ser_rmp_compact(&to).len() + ser_rmp_owned(&to).len();

    type OwnSe = rmp_serde::Serializer<Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>>;
    let f_wu: fn(&mut Vec<u8>, u64) -> Result<rmp::Marker, rmp::encode::ValueWriteError> = rmp::encode::write_uint::<Vec<u8>>;
    let f_ws: fn(&mut Vec<u8>, &str) -> Result<(), rmp::encode::ValueWriteError> = rmp::encode::write_str::<Vec<u8>>;
    let f_ts: fn(&'static TwapState, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> = <TwapState as Serialize>::serialize;
    let f_to: fn(&'static TwapOrder, &'static mut OwnSe) -> Result<(), rmp_serde::encode::Error> = <TwapOrder as Serialize>::serialize;
    std::hint::black_box((f_wu, f_ws, f_ts, f_to));
    #[derive(Serialize)] struct BoolBulk { a: bool, b: bool, c: bool, d: bool, e: bool, f: bool }
    let bb = std::hint::black_box(BoolBulk { a: true, b: false, c: true, d: false, e: true, f: false });
    n += bool_owner::run_bools(std::hint::black_box(true)) + ser_rmp_named(&bb).len() + ser_rmp_compact(&bb).len() + ser_rmp_owned(&bb).len();
    for m in std::hint::black_box([rmp::Marker::True, rmp::Marker::False, rmp::Marker::Null, rmp::Marker::FixPos(1), rmp::Marker::FixStr(2), rmp::Marker::FixArray(3), rmp::Marker::FixMap(4)]) {
        n += m.to_u8() as usize;
    }
    let mut v1: Vec<u64> = Vec::new(); v1.reserve(n);
    let mut v2: Vec<[u8; 3]> = Vec::new(); v2.reserve(n);
    n += v1.capacity() + v2.capacity();
    std::process::exit(n as i32 & 1);
}
