#![forbid(unsafe_code)]
//! Second crate that serializes the fee types of ftypes again (stand-in for a #115 crate that serializes fee state).
//! Without shared generics each crate gets its own rmp-serde monomorphizations; the owned-writer DayParent and
//! DayRates serializers from this crate are the bodies RE-004-node115-fee-day-parent-owned-rmp compares.
use serde::Serialize;
use ftypes::{others, sched, tier, vip};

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
    let n = n + ser_rmp_named(&dp).len() + ser_rmp_compact(&dp).len() + ser_rmp_owned(&dp).len();
    let d0 = chrono::NaiveDate::from_ymd_opt(2024, 1, 2).unwrap().and_hms_opt(1, 2, 3).unwrap();
    let lt = std::hint::black_box(vip::LastTime { b: 3, l: Some(vip::Time(d0)) });
    let n = n + ser_rmp_named(&lt).len() + ser_rmp_compact(&lt).len();
    let ta = std::hint::black_box(vip::TimeA { t: vip::Time(d0), x: 1 });
    let n = n + ser_rmp_named(&ta).len() + ser_rmp_compact(&ta).len();
    let tb = std::hint::black_box(vip::TimeB { s: vip::Time(d0), y: 1.0, z: vip::Time(d0) });
    let n = n + ser_rmp_named(&tb).len() + ser_rmp_compact(&tb).len();
    n
}
