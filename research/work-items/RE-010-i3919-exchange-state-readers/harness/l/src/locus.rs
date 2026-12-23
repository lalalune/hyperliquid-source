//! `Locus`, the first element of the exchange state, with the 16 fields named in RE-008-locus-msc-fields-115.
//! Field types come from the element decoders' expecting texts and drop calls in the node's readers
//! (0x2fc21d0, 0x1ac8460). `BolePool`, the `uaR` item, and the value types of `ust`, `uac`, `vlt` are stand-ins.
use super::*;
use exch::{BackstopLiquidator, BucketCounter, BucketLimits, Reserves, ScaledVlm, SeqMap};
use std::num::NonZeroU64;

/// The perpetual clearinghouses, one per dex (`tuple struct Clearinghouses`, 0x510-byte items).
#[derive(De)] pub struct Clearinghouses(pub Vec<ClsItem>);
// Model the 19 field names and 0x510 stride. The scalars at halted_assets,
// override_max_signed_distances_from_oracle and isolated_* stand in for
// unresolved collections. This is only a probe for the enclosing vector.
#[derive(De)]
#[serde(rename = "Clearinghouse")]
pub struct ClsItem {
    pub meta: trackers::PerpMeta,
    pub user_states: trackers::UserStates,
    pub oracle: oracle_hip3::Oracle,
    pub total_net_deposit: Ntli,
    pub total_non_bridge_deposit: Ntl,
    pub perform_auto_deleveraging: bool,
    pub adl_shortfall_remaining: Ntl,
    pub bridge2_withdraw_fee: UsdcNtl,
    #[serde(default)]
    pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledVlms,
    pub halted_assets: u32,
    pub override_max_signed_distances_from_oracle: u64,
    pub max_withdraw_leverage: oracle_hip3::MaxLeverage,
    pub last_set_global_time: Time,
    #[serde(default)]
    pub lnsgt: Time,
    pub usdc_ntl_scale: oracle_hip3::UsdcNtlScaleSerde,
    pub isolated_external: u64,
    pub isolated_oracle: u32,
    pub moh: oracle_hip3::MainOrHip3,
    #[serde(default)]
    pub znfn: Ntl,
}
/// Stand-in for the `ust` value, the node's `struct UserState` read by 0x33a2a10 (fields include `fb`, `ln`, `s`):
/// 64 bytes without drop glue (the map's entries are 0x60 bytes and are freed without a drop loop, 0x30017d0).
#[derive(De)] pub struct UstUserState(pub [u64; 8]);
/// Stand-in for a `vlt` value: 0xb8 bytes with drop glue (rows of 0xd0 bytes, element drop 0x45353c0).
#[derive(De)] pub struct VltRow { pub a: Vec<u64>, pub b: [u64; 20] }
/// `enum Chain`; the simulate-panic check compares the byte with 3.
#[derive(De, Clone, Copy)] pub enum Chain { Local, Sandbox, Testnet, Mainnet }
/// One `uaR` item: an enum whose first variants are Perp, Spot, Token and Pdi (RE-008-locus-uar-item-115).
#[derive(De)] pub enum UarItem { Perp(exch::Perp), Spot(exch::Spot), Token(Token), Pdi(u64) }
// `BolePool` and its defaults are taken from RE-008-alt-state-type-decoders (harness/state/l/src/fam.rs).

/// The clock of the timing library the node links (`unix_millis`, milliseconds since the given instant).
static EPOCH: u64 = 0;
#[allow(unsafe_code)]
extern "Rust" { fn unix_millis(since: &u64) -> u64; }
#[allow(unsafe_code)]
impl BucketGuard {
    /// Guard whose last bucket is the current one.
    pub fn now(millis: u64) -> Self { let n = NonZeroU64::new(millis).unwrap(); BucketGuard(BucketGuardInner { last_bucket: unsafe { unix_millis(&EPOCH) } / n, bucket_millis: n }) }
}
fn limits(n: usize, m: u64) -> BucketLimits { BucketLimits { n, m: NonZeroU64::new(m).unwrap() } }
fn pmmt() -> u64 { 10 }
fn pmmu() -> u64 { 100_000 }
fn bog() -> BucketGuard { BucketGuard::now(3_000) }
fn pmdl() -> BucketLimits { limits(50_000, 86_400_000) }
fn pml() -> BucketLimits { limits(10, 60_000) }
fn ubgl() -> BucketLimits { limits(100, 60_000) }
fn ubul() -> BucketLimits { limits(10, 60_000) }
signed_qty!(UsdcNtliPriv, UsdcNtli);
/// Borrow and lend pool.
#[derive(De)] pub struct BolePool {
    #[serde(default)] pub dp: bool, #[serde(default)] pub du: bool, #[serde(default)] pub o: bool, #[serde(default)] pub os: bool,
    #[serde(default = "pmmt")] pub pmmt: u64, #[serde(default = "pmmu")] pub pmmu: u64, #[serde(default)] pub e: bool,
    #[serde(default)] pub pmv: ScaledVlm, #[serde(default)] pub pma: UsdcNtli, pub r: Reserves, pub p: f64, pub n: f64, pub b: BackstopLiquidator,
    #[serde(default = "bog")] pub bog: BucketGuard, #[serde(default = "pmdl")] pub pmdl: BucketLimits, #[serde(default = "pml")] pub pml: BucketLimits,
    #[serde(default)] pub uobc: BucketCounter, #[serde(default = "ubgl")] pub ubgl: BucketLimits, #[serde(default = "ubul")] pub ubul: BucketLimits,
    #[serde(default)] pub bwo: bool, pub mbs: UsdcNtl, pub u: L1Map<User, book::BoleUserState>,
}
/// Stand-in for a `uac` value: 0xc8 bytes without drop glue (entries of 0xe8 bytes, RE-009-node115-rmp-locus-uac-root; drop 0x3006660 has no element loop).
#[derive(De)] pub struct UacRow(pub [u64; 25]);
#[derive(De)]
pub struct Locus {
    pub ctx: agents::Context,
    pub cls: Clearinghouses,
    pub scl: spot_evm::SpotClearinghouse,
    pub ftr: trackers::FeeTracker,
    pub ust: SeqMap<User, UstUserState>,
    pub chn: Chain,
    pub pdl: bool,
    #[serde(default)]
    pub uaR: L1Map<User, Vec<UarItem>>,
    pub blp: BolePool,
    pub qus: std::collections::BTreeSet<Address>,
    pub ctr: exch::ExchangeCounters,
    pub uac: SeqMap<User, UacRow>,
    pub vlt: L1Map<User, VltRow>,
    pub hcm: votes::Hip3CrossMarginTradingMode,
    pub pmu: u64,
    #[serde(default)]
    pub msc: exch::LocusMisc,
}
/// The offset and size of every field in the node's Locus box (RE-008-locus-msc-fields-115).
#[cfg(feature = "sizes")]
mod sizes {
    use super::*;
    use std::mem::{offset_of, size_of};
    const _: () = assert!(size_of::<Locus>() == 0xba0);
    const _: () = assert!(size_of::<ClsItem>() == 0x510 && size_of::<(User, VltRow)>() == 0xd0 && size_of::<(User, Vec<UarItem>)>() == 0x30);
    const _: () = assert!(offset_of!(Locus, ctx) == 0x0 && size_of::<agents::Context>() == 0x80);
    const _: () = assert!(offset_of!(Locus, scl) == 0x80 && size_of::<spot_evm::SpotClearinghouse>() == 0x5f0);
    const _: () = assert!(offset_of!(Locus, blp) == 0x670 && size_of::<BolePool>() == 0x150);
    const _: () = assert!(offset_of!(Locus, cls) == 0x7c0 && size_of::<Clearinghouses>() == 0x18);
    const _: () = assert!(offset_of!(Locus, ftr) == 0x7d8 && size_of::<trackers::FeeTracker>() == 0x190);
    const _: () = assert!(offset_of!(Locus, ust) == 0x968 && size_of::<SeqMap<User, UstUserState>>() == 0x48);
    const _: () = assert!(offset_of!(Locus, uac) == 0x9b0 && size_of::<SeqMap<User, UacRow>>() == 0x48);
    const _: () = assert!(offset_of!(Locus, uaR) == 0x9f8 && size_of::<L1Map<User, Vec<UarItem>>>() == 0x20);
    const _: () = assert!(offset_of!(Locus, vlt) == 0xa18 && size_of::<L1Map<User, VltRow>>() == 0x20);
    const _: () = assert!(offset_of!(Locus, msc) == 0xa38 && size_of::<exch::LocusMisc>() == 0x40);
    const _: () = assert!(offset_of!(Locus, ctr) == 0xa78 && size_of::<exch::ExchangeCounters>() == 0x100);
    const _: () = assert!(offset_of!(Locus, qus) == 0xb78 && size_of::<std::collections::BTreeSet<Address>>() == 0x18);
    const _: () = assert!(offset_of!(Locus, pmu) == 0xb90 && size_of::<u64>() == 0x8);
    const _: () = assert!(offset_of!(Locus, pdl) == 0xb98 && size_of::<bool>() == 0x1);
    const _: () = assert!(offset_of!(Locus, hcm) == 0xb99 && size_of::<votes::Hip3CrossMarginTradingMode>() == 0x1);
    const _: () = assert!(offset_of!(Locus, chn) == 0xb9a && size_of::<Chain>() == 0x1);
}
pub fn run(b: &[u8]) { use_it::<Locus>(b); }

#[inline(never)]
#[cfg(any(feature = "walk", not(feature = "plain")))]
pub fn walks() {
    super::WalkIt::go(std::hint::black_box(<L1Map<User, book::BoleUserState>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, Vec<UarItem>>>::default()));
    super::WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<Address>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, VltRow>>::default()));
}
