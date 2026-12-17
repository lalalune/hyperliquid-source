#![forbid(unsafe_code)]
//! Clean-room model of the node #115 VIP fee struct MessagePack serializer (RE-004-node115-vip-fees-rmp).
//!
//! vip::VipFees is the reconstructed type: ntl_cutoff (a derived u64 newtype), rates (stored as
//! [f64; 4], serialized through serde(into) as the FeeRateMapSerde newtype of a 4-tuple) and
//! staking_keep_frac_for_referrer. The tier, others and sched modules only provide other callers of
//! the rmp-serde write helpers so ThinLTO keeps them out of line, as in #115.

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

pub mod vip {
    use serde::Serialize;
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct FeeRateMapSerde(pub (f64, f64, f64, f64));

    #[derive(Clone, Copy, Debug, Serialize)]
    #[serde(into = "FeeRateMapSerde")]
    pub struct FeeRateMap {
        pub rates: [f64; 4],
    }

    impl From<FeeRateMap> for FeeRateMapSerde {
        fn from(m: FeeRateMap) -> Self {
            FeeRateMapSerde((m.rates[0], m.rates[1], m.rates[2], m.rates[3]))
        }
    }

    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Ntl(pub u64);

    #[derive(Clone, Debug, Serialize)]
    pub struct VipFees {
        pub ntl_cutoff: Ntl,
        pub rates: FeeRateMap,
        pub staking_keep_frac_for_referrer: f64,
    }
}

pub mod sched {
    use serde::Serialize;
    use crate::tier::MakerFractionTier;
    #[derive(Clone, Debug, Serialize)]
    pub struct Schedule {
        pub tiers: Vec<MakerFractionTier>,
        pub base: f64,
        pub vip: Vec<crate::vip::VipFees>,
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
    let t = std::hint::black_box(sched::Schedule { tiers: vec![tier::MakerFractionTier { maker_fraction_cutoff: 0.5, add: 1.0 }], base: 2.0, vip: vec![vip::VipFees { ntl_cutoff: vip::Ntl(1), rates: vip::FeeRateMap { rates: [1.0; 4] }, staking_keep_frac_for_referrer: 0.5 }] });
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
