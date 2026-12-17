#![forbid(unsafe_code)]
//! Clean-room model of node #115 fee types and their MessagePack serializers
//! (RE-004-node115-fee-day-parent-owned-rmp; derived from the RE-004-node115-fee-day-rates-rmp harness).
//!
//! Changes against that harness: vip::DayParent.b is a Frac(f64) newtype (skipped when zero), and
//! ser_rmp_owned serializes the fee types through rmp_serde::Serializer<Vec<u8>> (owned writer). The
//! tracker crate serializes DayParent through an owned writer as well; its DayParent and DayRates
//! owned-writer monos are the bodies compared against #115.

use serde::Serialize;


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
    fn is_false(x: &bool) -> bool {
        !*x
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

    fn is_zero4(r: &[f64; 4]) -> bool {
        (r[0], r[1], r[2], r[3]) == (0.0, 0.0, 0.0, 0.0)
    }
    fn zero_map(m: &FeeRateMap) -> bool {
        (m.rates[0], m.rates[1], m.rates[2], m.rates[3]) == (0.0, 0.0, 0.0, 0.0)
    }
    impl FeeRateMap {
        pub fn is_zero(&self) -> bool {
            is_zero4(&self.rates)
        }
    }

    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct DayRates {
        #[serde(rename = "b", skip_serializing_if = "zero_map")]
        pub b: FeeRateMap,
        #[serde(rename = "n", skip_serializing_if = "zero_map")]
        pub n: FeeRateMap,
        #[serde(rename = "e")]
        pub e: chrono::NaiveDate,
    }

    fn fr_zero(x: &Frac) -> bool {
        x.0 == 0.0
    }
    fn f_zero(x: &f64) -> bool {
        *x == 0.0
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct DayParent {
        #[serde(rename = "r", skip_serializing_if = "zero_map")]
        pub r: FeeRateMap,
        #[serde(rename = "b", skip_serializing_if = "fr_zero")]
        pub b: Frac,
        #[serde(rename = "t", skip_serializing_if = "Option::is_none")]
        pub t: Option<DayRates>,
        #[serde(rename = "s", skip_serializing_if = "f_zero")]
        pub s: f64,
    }

    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct Time(pub chrono::NaiveDateTime);
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct LastTime {
        #[serde(rename = "b", skip_serializing_if = "is_zero")]
        pub b: u64,
        #[serde(rename = "l", skip_serializing_if = "Option::is_none")]
        pub l: Option<Time>,
    }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct TimeA { pub t: Time, pub x: u64 }
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct TimeB { pub s: Time, pub y: f64, pub z: Time }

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

pub fn run() -> usize {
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
    let dr = std::hint::black_box(vip::DayRates { b: vip::FeeRateMap { rates: [1.0; 4] }, n: vip::FeeRateMap { rates: [0.0; 4] }, e: chrono::NaiveDate::from_ymd_opt(2024, 1, 2).unwrap() });
    let n = n + ser_rmp_named(&dr).len() + ser_rmp_compact(&dr).len();
    let dp = std::hint::black_box(vip::DayParent { r: vip::FeeRateMap { rates: [1.0; 4] }, b: vip::Frac(0.5), t: Some(dr), s: 0.25 });
    let n = n + ser_rmp_named(&dp).len() + ser_rmp_compact(&dp).len();
    let d0 = chrono::NaiveDate::from_ymd_opt(2024, 1, 2).unwrap().and_hms_opt(1, 2, 3).unwrap();
    let lt = std::hint::black_box(vip::LastTime { b: 3, l: Some(vip::Time(d0)) });
    let n = n + ser_rmp_named(&lt).len() + ser_rmp_compact(&lt).len();
    let ta = std::hint::black_box(vip::TimeA { t: vip::Time(d0), x: 1 });
    let n = n + ser_rmp_named(&ta).len() + ser_rmp_compact(&ta).len();
    let tb = std::hint::black_box(vip::TimeB { s: vip::Time(d0), y: 1.0, z: vip::Time(d0) });
    let n = n + ser_rmp_named(&tb).len() + ser_rmp_compact(&tb).len();
    let n = n + ser_rmp_owned(&t.tiers[0]).len() + ser_rmp_owned(&t.vip[0]).len() + ser_rmp_owned(&p.stake_discount_tiers.tiers[0]).len();
    let n = n + ser_rmp_owned(&bs).len() + ser_rmp_owned(&q).len() + ser_rmp_owned(&fl).len() + ser_rmp_owned(&dr).len() + ser_rmp_owned(&dp).len();
    let n = n + ser_rmp_owned(&lt).len() + ser_rmp_owned(&ta).len() + ser_rmp_owned(&tb).len();
    n
}
