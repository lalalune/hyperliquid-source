//! `Locus`, the first element of the exchange state, with the 16 fields named in RE-008-locus-msc-fields-115.
//! Field types come from the element decoders' expecting texts and drop calls in the node's readers
//! (0x2fc21d0, 0x1ac8460). `BolePool`, the `uaR` item, and the value type of `ust` are stand-ins.
use super::*;
use exch::{BackstopLiquidator, BucketCounter, BucketLimits, Reserves, ScaledVlm, SeqMap};
use std::num::NonZeroU64;

/// The perpetual clearinghouses, one per dex (`tuple struct Clearinghouses`, 0x510-byte items).
#[derive(Clone)] pub struct Clearinghouses(pub Vec<oracle_hip3::Clearinghouse>);
/// Stand-in for the `ust` value, the node's `struct UserState` read by 0x33a2a10 (fields include `fb`, `ln`, `s`):
/// 64 bytes without drop glue (the map's entries are 0x60 bytes and are freed without a drop loop, 0x30017d0).
#[derive(Clone)] pub struct UstUserState(pub [u64; 8]);
/// `enum Chain`; the simulate-panic check compares the byte with 3.
#[derive(Clone, Copy)] pub enum Chain { Local, Sandbox, Testnet, Mainnet }
/// One `uaR` item: an enum whose first variants are Perp, Spot, Token and Pdi (RE-008-locus-uar-item-115).
#[derive(Clone)] pub enum UarItem { Perp(exch::Perp), Spot(exch::Spot), Token(Token), Pdi(u64) }
// `BolePool` is taken from RE-008-alt-state-type-decoders (harness/state/l/src/fam.rs).

signed_qty!(UsdcNtliPriv, UsdcNtli);
/// Borrow and lend pool.
#[derive(Clone)] pub struct BolePool {
    pub dp: bool, pub du: bool, pub o: bool, pub os: bool,
    pub pmmt: u64, pub pmmu: u64, pub e: bool,
    pub pmv: ScaledVlm, pub pma: UsdcNtli, pub r: Reserves, pub p: f64, pub n: f64, pub b: BackstopLiquidator,
    pub bog: BucketGuard, pub pmdl: BucketLimits, pub pml: BucketLimits,
    pub uobc: BucketCounter, pub ubgl: BucketLimits, pub ubul: BucketLimits,
    pub bwo: bool, pub mbs: UsdcNtl, pub u: L1Map<User, book::BoleUserState>,
}
#[derive(Clone)]
pub struct Locus {
    pub ctx: agents::Context,
    pub cls: Clearinghouses,
    pub scl: spot_evm::SpotClearinghouse,
    pub ftr: trackers::FeeTracker,
    pub ust: SeqMap<User, UstUserState>,
    pub chn: Chain,
    pub pdl: bool,
    pub uaR: L1Map<User, Vec<UarItem>>,
    pub blp: BolePool,
    pub qus: std::collections::BTreeSet<Address>,
    pub ctr: exch::ExchangeCounters,
    pub uac: SeqMap<User, exch::AbstractionCounters>,
    pub vlt: L1Map<User, trackers::Vault>,
    pub hcm: votes::Hip3CrossMarginTradingMode,
    pub pmu: u64,
    pub msc: exch::LocusMisc,
}
/// The offset and size of every field in the node's Locus box (RE-008-locus-msc-fields-115).
mod sizes {
    use super::*;
    use std::mem::{offset_of, size_of};
    const _: () = assert!(size_of::<Locus>() == 0xba0);
    const _: () = assert!(offset_of!(Locus, ctx) == 0x0 && size_of::<agents::Context>() == 0x80);
    const _: () = assert!(offset_of!(Locus, scl) == 0x80 && size_of::<spot_evm::SpotClearinghouse>() == 0x5f0);
    const _: () = assert!(offset_of!(Locus, blp) == 0x670 && size_of::<BolePool>() == 0x150);
    const _: () = assert!(offset_of!(Locus, cls) == 0x7c0 && size_of::<Clearinghouses>() == 0x18);
    const _: () = assert!(offset_of!(Locus, ftr) == 0x7d8 && size_of::<trackers::FeeTracker>() == 0x190);
    const _: () = assert!(offset_of!(Locus, ust) == 0x968 && size_of::<SeqMap<User, UstUserState>>() == 0x48);
    const _: () = assert!(offset_of!(Locus, uac) == 0x9b0 && size_of::<SeqMap<User, exch::AbstractionCounters>>() == 0x48);
    const _: () = assert!(offset_of!(Locus, uaR) == 0x9f8 && size_of::<L1Map<User, Vec<UarItem>>>() == 0x20);
    const _: () = assert!(offset_of!(Locus, vlt) == 0xa18 && size_of::<L1Map<User, trackers::Vault>>() == 0x20);
    const _: () = assert!(offset_of!(Locus, msc) == 0xa38 && size_of::<exch::LocusMisc>() == 0x40);
    const _: () = assert!(offset_of!(Locus, ctr) == 0xa78 && size_of::<exch::ExchangeCounters>() == 0x100);
    const _: () = assert!(offset_of!(Locus, qus) == 0xb78 && size_of::<std::collections::BTreeSet<Address>>() == 0x18);
    const _: () = assert!(offset_of!(Locus, pmu) == 0xb90 && size_of::<u64>() == 0x8);
    const _: () = assert!(offset_of!(Locus, pdl) == 0xb98 && size_of::<bool>() == 0x1);
    const _: () = assert!(offset_of!(Locus, hcm) == 0xb99 && size_of::<votes::Hip3CrossMarginTradingMode>() == 0x1);
    const _: () = assert!(offset_of!(Locus, chn) == 0xb9a && size_of::<Chain>() == 0x1);
}
