//! The fee records that rmp-serde writes: pairs, quad, flags and the staking discount tier. Project-authored, MIT.
//! The types are those of RE-004-node115-fee-owned-vec-rmp-2 and RE-004-i3913-fees-right-instances, joined in one program, so that all
//! users of the shared writers are in one place. Keys are texts of the target; type and field names are descriptive.
use serde::Serialize;

mod alloc;
mod l1_map;
mod referrals;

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

    /// Volume of one day, scaled and raw.
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct ScaledAndRawVlm {
        #[serde(rename = "s", skip_serializing_if = "is_zero")]
        pub scaled: u64,
        #[serde(rename = "r", skip_serializing_if = "is_zero")]
        pub raw: u64,
    }
    /// Scaled volume of one day, added and crossed.
    #[derive(Clone, Copy, Debug, Serialize)]
    pub struct AddCrossScaledVlm {
        #[serde(rename = "a", skip_serializing_if = "is_zero")]
        pub add: u64,
        #[serde(rename = "c", skip_serializing_if = "is_zero")]
        pub cross: u64,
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
    referrals::users();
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
    let sr = std::hint::black_box(vip::ScaledAndRawVlm { scaled: 1, raw: 2 });
    let n = n + ser_rmp_named(&sr).len() + ser_rmp_compact(&sr).len();
    let ac = std::hint::black_box(vip::AddCrossScaledVlm { add: 1, cross: 2 });
    let n = n + ser_rmp_named(&ac).len() + ser_rmp_compact(&ac).len();
    let n = n + ser_rmp_owned(&p.stake_discount_tiers.tiers[0]).len();
    let n = n + ser_rmp_owned(&bs).len() + ser_rmp_owned(&q).len() + ser_rmp_owned(&fl).len();
    std::process::exit(n as i32 & 1);
}
