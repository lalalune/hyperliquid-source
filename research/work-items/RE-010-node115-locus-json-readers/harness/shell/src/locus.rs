//! `Locus`, the first element of the exchange state (16 fields).
use crate::base::*;
use serde::{Deserialize as De, Deserializer};
use std::collections::BTreeSet;
use std::num::NonZeroI32;

// Nested records: size, alignment, first word and drop are those of the node, the other fields are not modelled.
#[derive(De, Clone, Copy)] #[repr(C)] pub struct Context { pub tx_index: Option<u64>, pub rest: Fill<14> }
owning_record!(SpotClearinghouse, Option<u64>, 174);
#[cfg(not(feature = "fees_drop_known"))]
owning_record!(FeeTracker, Cap, 33);
#[cfg(feature = "fees_drop_known")]
#[derive(De)] #[repr(C)] pub struct FeeTracker { pub first: Cap, pub a: L1Map<u64, Fill<22>>, pub b: SeqMap<u64, Fill<4>>, pub c: L1Map<User, BoleRow>, pub rest: Fill<30> }
#[derive(De)] #[repr(C)] pub struct BolePool { pub first: Option<u64>, pub pmv: L1Map<u64, Fill<22>>, pub r: SeqMap<u64, Fill<4>>, pub u: L1Map<User, BoleRow>, pub rest: Fill<23> }
#[derive(De)] #[repr(C)] pub struct BoleRow { pub list: Vec<u64>, pub rest: Fill<4> }
owning_record!(ClsItem, u64, 147);
#[derive(De, Clone, Copy)] #[repr(C)] pub struct ExchangeCounters { pub n: u64, pub day: NonZeroI32, pub sec: u32, pub rest: Fill<30> }
#[derive(De, Clone, Copy)] #[repr(C)] pub struct UstRow { pub first: u64, pub rest: Fill<7> }
#[derive(De, Clone, Copy)] #[repr(C)] pub struct UacRow { pub first: u64, pub rest: Fill<24> }
owning_record!(VltRow, u64, 8);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UarItem { pub kind: u32, pub id: u64 }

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
/// The node also takes these trees apart by value elsewhere, so their iterators stay functions.
#[inline(never)]
pub fn walk(l: Locus) {
    fn tree<K, V>(m: L1Map<K, V>) { if let Store::Large(t) = m.store { for row in t { std::hint::black_box(row); } } }
    // With this loop the step of the inner iterator has a second user and stays a function. In the drop of the outer
    // tree it is then called from a nested loop, where LLVM inlines up to a cost of 525.
    #[cfg(not(feature = "whole_sets"))]
    if let Store::Large(t) = l.uaR.store { for (k, set) in t { std::hint::black_box(k); for item in set { std::hint::black_box(item); } } }
    #[cfg(feature = "whole_sets")]
    tree(l.uaR);
    tree(l.vlt); tree(l.msc.uts); tree(l.blp.u); tree(l.blp.pmv);
    for u in l.qus { std::hint::black_box(u); }
}
/// A reader that owns an I/O error: a second user of the drop of `std::io::Error` in the unit of the JSON readers.
#[cfg(feature = "io_error_user")]
pub struct Broken(pub Option<std::io::Error>);
#[cfg(feature = "io_error_user")]
impl std::io::Read for Broken { fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> { Ok(std::hint::black_box(b.len())) } }
pub fn run(b: &[u8]) {
    #[cfg(feature = "io_error_user")]
    let _ = std::hint::black_box(serde_json::from_reader::<Broken, bool>(Broken(std::hint::black_box(None))));
    if let Some(l) = std::hint::black_box(None::<Locus>) { walk(l); }
    // A second caller of the reader of ignored values, in another unit.
    let _ = std::hint::black_box(<serde::de::IgnoredAny as De>::deserialize(&mut rmp_serde::Deserializer::from_read_ref(b)));
    use_it::<Locus>(b);
    use_it::<Option<Locus>>(b);
    use_it::<(Locus, Locus)>(b);
}
