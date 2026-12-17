#![forbid(unsafe_code)]
//! Clean-room model of node #115 fee rmp-serde serializers (RE-004-node115-fee-owned-vec-rmp-2).
//!
//! Harness of RE-004-node115-fee-skip-zero-quad-rmp plus vip::Flags (two Flag(bool) newtype fields
//! serialized as "r" and "b", skipped when false) and ser_rmp_owned, which serializes BuySell, Quad
//! and Flags through rmp_serde::Serializer<Vec<u8>> (owned writer, struct-map config). Field meanings
//! are not recovered. The other types are the sibling serializers of the earlier fee rmp packets; they
//! keep the rmp-serde write helpers out of line under ThinLTO, as in #115.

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
    pub struct Frac(pub f64);
    fn is_zero_i(x: &i64) -> bool {
        *x == 0
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Flag(pub bool);
    fn flag_off(x: &Flag) -> bool {
        !x.0
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Flags {
        #[serde(rename = "r", skip_serializing_if = "flag_off")]
        pub r: Flag,
        #[serde(rename = "b", skip_serializing_if = "flag_off")]
        pub b: Flag,
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Quad {
        #[serde(rename = "w", skip_serializing_if = "is_zero")]
        pub w: u64,
        #[serde(rename = "u", skip_serializing_if = "is_zero")]
        pub u: u64,
        #[serde(rename = "C", skip_serializing_if = "is_zero_i")]
        pub c: i64,
        #[serde(rename = "P", skip_serializing_if = "is_zero_i")]
        pub p: i64,
    }
    fn is_zero(x: &u64) -> bool {
        *x == 0
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct BuySell {
        #[serde(rename = "b", skip_serializing_if = "is_zero")]
        pub buy: u64,
        #[serde(rename = "s", skip_serializing_if = "is_zero")]
        pub sell: u64,
    }

    /// Six counters, keys V U C r F T, each left out when zero. Meanings are not recovered.
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct UserFeeBucket {
        #[serde(rename = "V", skip_serializing_if = "is_zero")]
        pub v: u64,
        #[serde(rename = "U", skip_serializing_if = "is_zero")]
        pub u: u64,
        #[serde(rename = "C", skip_serializing_if = "is_zero")]
        pub c: u64,
        #[serde(rename = "r", skip_serializing_if = "is_zero")]
        pub r: u64,
        #[serde(rename = "F", skip_serializing_if = "is_zero")]
        pub f: u64,
        #[serde(rename = "T", skip_serializing_if = "is_zero")]
        pub t: u64,
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct StakeDiscountTier {
        #[serde(rename = "boms")]
        pub bps_of_max_supply_staked: Frac,
        pub discount: Frac,
    }
    #[derive(Clone, Debug, Serialize)]
    pub struct StakeDiscountTiers {
        pub tiers: Vec<StakeDiscountTier>,
    }
    #[derive(Clone, Debug, Serialize)]
    pub struct Parent {
        pub vip: Vec<crate::vip::VipFees>,
        pub mm: Vec<crate::tier::MakerFractionTier>,
        pub referrer_keep: f64,
        pub stake_discount_tiers: StakeDiscountTiers,
        pub weigh: bool,
    }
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

#[inline(never)]
pub fn ser_rmp_owned<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()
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
    let p = std::hint::black_box(vip::Parent { vip: vec![], mm: vec![], referrer_keep: 1.0, stake_discount_tiers: vip::StakeDiscountTiers { tiers: vec![vip::StakeDiscountTier { bps_of_max_supply_staked: vip::Frac(1.0), discount: vip::Frac(0.5) }] }, weigh: true });
    let n = n + ser_rmp_named(&p).len() + ser_rmp_compact(&p).len();
    let bs = std::hint::black_box(vip::BuySell { buy: 1, sell: 2 });
    let n = n + ser_rmp_named(&bs).len() + ser_rmp_compact(&bs).len();
    let q = std::hint::black_box(vip::Quad { w: 1, u: 2, c: -3, p: 4 });
    let n = n + ser_rmp_named(&q).len() + ser_rmp_compact(&q).len();
    let fl = std::hint::black_box(vip::Flags { r: vip::Flag(true), b: vip::Flag(false) });
    let n = n + ser_rmp_named(&fl).len() + ser_rmp_compact(&fl).len();
    let n = n + ser_rmp_owned(&bs).len() + ser_rmp_owned(&q).len() + ser_rmp_owned(&fl).len();
    let ub = std::hint::black_box(vip::UserFeeBucket { v: 1, u: 2, c: 3, r: 4, f: 5, t: 6 });
    let n = n + ser_rmp_named(&ub).len() + ser_rmp_compact(&ub).len() + ser_rmp_owned(&ub).len();
    std::process::exit(n as i32 & 1);
}
