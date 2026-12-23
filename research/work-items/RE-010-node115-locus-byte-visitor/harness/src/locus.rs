//! `Locus`, the first element of the exchange state (16 fields).
use crate::base::*;
use serde::{Deserialize as De, Deserializer};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

// Nested records: size, alignment, first word and drop are those of the node, the other fields are not modelled.
#[derive(De, Clone, Copy)] #[repr(C)] pub struct Context { pub tx_index: Option<u64>, pub rest: Fill<14> }
#[derive(De)] #[repr(C)] pub struct SpotClearinghouse { pub first: Option<u64>, pub rest: Fill<188> }
#[derive(De)] #[repr(C)] pub struct FeeTracker { pub first: Cap, pub rest: Fill<47> }
#[derive(De)] #[repr(C)] pub struct BolePool { pub first: Option<u64>, pub rest: Fill<40> }
#[derive(De)] #[repr(C)] pub struct ClsItem { pub first: u64, pub rest: Fill<161> }
#[derive(De, Clone, Copy)] #[repr(C)] pub struct ExchangeCounters { pub n: u64, pub day: NonZeroI32, pub sec: u32, pub rest: Fill<30> }
#[derive(De, Clone, Copy)] #[repr(C)] pub struct UstRow { pub first: u64, pub rest: Fill<7> }
#[derive(De, Clone, Copy)] #[repr(C)] pub struct UacRow { pub first: u64, pub rest: Fill<24> }
#[derive(De)] #[repr(C)] pub struct VltRow { pub first: u64, pub rest: Fill<22> }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UarItem { pub kind: u32, pub id: u64 }
keep_drop!(SpotClearinghouse, FeeTracker, BolePool, ClsItem, VltRow);

#[derive(De)] pub struct Clearinghouses(pub Vec<ClsItem>);
#[derive(De, Clone, Copy)] pub enum Chain { Local, Sandbox, Testnet, Mainnet }
#[derive(De, Clone, Copy)] pub enum Hip3CrossMarginTradingMode { #[serde(rename = "disabled")] Disabled, #[serde(rename = "reduceOnly")] ReduceOnly, #[serde(rename = "enabled")] Enabled }
/// Seconds as a float: zero or a positive finite value.
#[derive(Clone, Copy, Default)] pub struct Duration(f64);
impl Duration { pub fn new(v: f64) -> Option<Self> { if v.is_finite() && v >= 0.0 { Some(Self(v)) } else { None } } }
impl<'de> De<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Duration::new(v).ok_or_else(|| serde::de::Error::custom("invalid Duration"))
    }
}
/// Abstraction parameters and counters.
#[derive(De)] pub struct LocusMisc {
    #[serde(default = "apw")] pub apw: Duration, #[serde(default)] pub ape: bool, #[serde(default)] pub tse: bool, #[serde(default)] pub mts: u64,
    #[serde(default)] pub nts: u64, #[serde(default)] pub uts: L1Map<User, u64>, #[serde(default)] pub scri: bool,
}
fn apw() -> Duration { Duration::new(0.4).unwrap() }
impl Default for LocusMisc {
    #[inline] fn default() -> Self { Self { apw: apw(), ape: false, tse: false, mts: 0, nts: 0, uts: L1Map::default(), scri: false } }
}
#[derive(De)]
pub struct Locus {
    pub ctx: Context,
    pub cls: Clearinghouses,
    pub scl: SpotClearinghouse,
    pub ftr: FeeTracker,
    pub ust: SeqMap<User, UstRow>,
    pub chn: Chain,
    pub pdl: bool,
    #[serde(default)]
    pub uaR: L1Map<User, BTreeSet<UarItem>>,
    pub blp: BolePool,
    pub qus: BTreeSet<User>,
    pub ctr: ExchangeCounters,
    pub uac: SeqMap<User, UacRow>,
    pub vlt: L1Map<User, VltRow>,
    pub hcm: Hip3CrossMarginTradingMode,
    pub pmu: u64,
    #[serde(default)]
    pub msc: LocusMisc,
    /// Not in the node's field table: stands for a call after the last element that can unwind as far as rustc knows
    /// and that LLVM removes. Without it the default of `msc` is split into values in another order.
    #[serde(skip, default = "vanishing")]
    pub tail: (),
}
/// Too long for the MIR inliner, constant for LLVM.
#[inline]
fn vanishing() {
    let mut sum = 0u64;
    for i in 0..4u64 { sum += i; }
    assert!(sum == 6, "sum {}", sum);
}
const _: () = assert!(std::mem::size_of::<Locus>() == 0xba0);

fn use_it<'a, T: De<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
    let _ = std::hint::black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or("")));
}
pub fn run(b: &[u8]) {
    use_it::<Locus>(b);
    use_it::<Option<Locus>>(b);
    use_it::<(Locus, Locus)>(b);
}
