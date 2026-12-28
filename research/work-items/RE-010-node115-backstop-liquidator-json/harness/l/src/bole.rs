//! `BolePool`, the borrow and lend pool, below the record that holds it. Field names are the serde names in #115.
use super::*;
use exch::{BackstopLiquidator, BucketCounter, BucketLimits, Reserves, ScaledVlm};
use std::num::NonZeroU64;

fn limits(n: usize, m: u64) -> BucketLimits { BucketLimits { n, m: NonZeroU64::new(m).unwrap() } }
fn pmmt() -> u64 { 10 }
fn pmmu() -> u64 { 100_000 }
fn bog() -> BucketGuard { BucketGuard::new(NonZeroU64::new(3_000).unwrap()) }
fn pmdl() -> BucketLimits { limits(50_000, 86_400_000) }
fn pml() -> BucketLimits { limits(10, 60_000) }
fn ubgl() -> BucketLimits { limits(100, 60_000) }
fn ubul() -> BucketLimits { limits(10, 60_000) }
/// Nothing counted yet, as the length of an empty list. The call keeps the MIR inliner from copying `uobc` into the
/// visitor; LLVM still inlines it there. See the README, "Default of uobc".
#[cfg(not(feature = "derived"))]
fn zero() -> u64 { let v: Vec<u64> = Vec::new(); v.len() as u64 }
#[cfg(not(feature = "derived"))]
#[inline] fn uobc() -> BucketCounter { BucketCounter { n: zero(), t: Time::default() } }
#[cfg(feature = "derived")]
fn uobc() -> BucketCounter { BucketCounter::default() }
signed_qty!(UsdcNtliPriv, UsdcNtli);
/// Borrow and lend pool.
#[derive(De)] pub struct BolePool {
    #[serde(default)] pub dp: bool, #[serde(default)] pub du: bool, #[serde(default)] pub o: bool, #[serde(default)] pub os: bool,
    #[serde(default = "pmmt")] pub pmmt: u64, #[serde(default = "pmmu")] pub pmmu: u64, #[serde(default)] pub e: bool,
    #[serde(default)] pub pmv: ScaledVlm, #[serde(default)] pub pma: UsdcNtli, pub r: Reserves, pub p: f64, pub n: f64, pub b: BackstopLiquidator,
    #[serde(default = "bog")] pub bog: BucketGuard, #[serde(default = "pmdl")] pub pmdl: BucketLimits, #[serde(default = "pml")] pub pml: BucketLimits,
    #[serde(default = "uobc")] pub uobc: BucketCounter, #[serde(default = "ubgl")] pub ubgl: BucketLimits, #[serde(default = "ubul")] pub ubul: BucketLimits,
    #[serde(default)] pub bwo: bool, pub mbs: UsdcNtl, pub u: L1Map<User, book::BoleUserState>,
}
/// Stand-in for the record around the pool. In #115 that is `Locus` (0x1f7e100 and 0x4112920 call the pool readers).
#[derive(De)] pub struct Holder { pub blp: BolePool, pub n: u64 }

/// Hand a map's rows on as a list.
#[inline(never)]
fn rows<K, V>(m: std::collections::BTreeMap<K, V>) { std::hint::black_box(m.into_iter().collect::<Vec<_>>()); }
/// Read the root once with the string reader. The two by-value uses make rustc inline `BTreeMap::drop` as in #115.
pub fn run<const Z: usize>(b: &[u8]) {
    #[cfg(feature = "ballast")] std::hint::black_box(exch::ballast::<Z>(b.len() as u64));
    let _ = std::hint::black_box(serde_json::from_str::<Holder>(std::str::from_utf8(b).unwrap_or("")));
    #[cfg(feature = "wide")]
    { let _ = std::hint::black_box(serde_json::from_slice::<Holder>(b)); }
    rows::<exch::BoleToken, exch::LegMap<exch::UserTokenLegState>>(std::hint::black_box(Default::default()));
    rows::<exch::BoleToken, exch::Reserve>(std::hint::black_box(Default::default()));
}
