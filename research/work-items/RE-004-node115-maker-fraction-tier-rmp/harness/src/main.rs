#![forbid(unsafe_code)]
//! Clean-room model of the node #115 fee tier (maker_fraction_cutoff, add) MessagePack serializer.
//!
//! tier::MakerFractionTier is the reconstructed type. The others and sched modules only give the
//! rmp-serde write helpers several callers so ThinLTO keeps them out of line, as in #115.

use serde::Serialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod tier {
    use serde::Serialize;
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct MakerFractionTier {
        pub maker_fraction_cutoff: f64,
        pub add: f64,
    }
}

pub mod others {
    use serde::Serialize;
    #[derive(Clone, Debug, Serialize)]
    pub struct A { pub x: f64, pub y: f64, pub z: f64 }
    #[derive(Clone, Debug, Serialize)]
    pub struct B { pub name: String, pub v: f64, pub w: u64 }
    #[derive(Clone, Debug, Serialize)]
    pub struct C { pub p: f64, pub q: Vec<f64>, pub r: bool }
    #[derive(Clone, Debug, Serialize)]
    pub struct D { pub a: A, pub b: B, pub c: C, pub s: f64 }
    #[derive(Clone, Debug, Serialize)]
    pub struct E { pub l: Vec<A>, pub m: f64, pub n: String }
}

pub mod sched {
    use serde::Serialize;
    use crate::tier::MakerFractionTier;
    #[derive(Clone, Debug, Serialize)]
    pub struct Schedule {
        pub tiers: Vec<MakerFractionTier>,
        pub base: f64,
    }
}

#[inline(never)]
pub fn ser_rmp_named<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}

#[inline(never)]
pub fn ser_rmp_compact<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap()
}

fn main() {
    use others::*;
    let t = std::hint::black_box(sched::Schedule { tiers: vec![tier::MakerFractionTier { maker_fraction_cutoff: 0.5, add: 1.0 }], base: 2.0 });
    let a = A { x: 1.0, y: 2.0, z: 3.0 };
    let b = B { name: String::from("b"), v: 1.0, w: 2 };
    let c = C { p: 1.0, q: vec![1.0], r: true };
    let d = std::hint::black_box(D { a: a.clone(), b: b.clone(), c: c.clone(), s: 4.0 });
    let e = std::hint::black_box(E { l: vec![a], m: 1.0, n: String::new() });
    let n = ser_rmp_named(&t).len() + ser_rmp_compact(&t).len()
        + ser_rmp_named(&d).len() + ser_rmp_compact(&d).len()
        + ser_rmp_named(&e).len() + ser_rmp_compact(&e).len();
    std::process::exit(n as i32 & 1);
}
