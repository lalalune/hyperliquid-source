//! Clean-room model of the per-dex asset setting lookup at node #115 0x449d7f0 (MIT). The harness is the
//! one of RE-007-i3916-resting-fee-rate (resting fee rate 0x4487fa0, kept as a company function) plus
//! DexCore::asset_setting. Names are stand-ins; only offsets, widths and control flow are evidenced.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use indexmap::map::{Entry, IndexMap};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Three-valued mode byte. Node #115 callers pass 0..=2, and 3 ends their input iteration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mode {
    A = 0,
    B = 1,
    C = 2,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limit {
    pub value: f64,
    pub mode: Mode,
}

/// 32-byte map value: limit at +0 (mode at +8), optional timestamp at +0x10 (date 0 = None).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AssetSetting {
    pub limit: Limit,
    pub until: Option<NaiveDateTime>,
}

impl Default for AssetSetting {
    fn default() -> Self {
        AssetSetting { limit: Limit { value: 1.0, mode: Mode::B }, until: None }
    }
}

/// Only the unit variant 0xf3 is produced here; Ok(()) takes the next free tag, 0x1a2.
#[repr(u16)]
pub enum DexError {
    Message(String) = 0,
    NotDeployed = 0xf3,
    Last = 0x1a1,
}

/// 0x510-byte per-dex record. Only +0x378 and the map at +0x3c0 are read.
#[repr(C)]
pub struct PerpDex {
    _before: [u64; 111],
    pub deployer: Option<String>,
    _gap: [u64; 6],
    pub settings: IndexMap<u64, AssetSetting>,
    pub kind: DexKind,
    _after: [u64; 30],
}

pub enum DexKind { Named(String), A, B }

pub type UserAddress = [u8; 20];
#[derive(Clone, Copy, Default)]
pub struct SecondarySplitRow { pub a: u64, pub b: u64, pub c: u64, pub d: u64 }
#[derive(Clone, Copy)]
pub struct ReferralCredit { pub amount: u64, pub recipient: UserAddress }
#[derive(Clone)]
pub struct BuilderCredit { pub shares: Vec<SecondarySplitRow>, pub amount: u64, pub address: UserAddress }
pub struct FeeBreakdown {
    pub referral: Option<ReferralCredit>,
    pub builder: Option<BuilderCredit>,
    pub debit: u64, pub rebate: u64, pub trial: u64, pub split: [i64; 2],
}
pub struct BuilderOrder { pub shares: Vec<SecondarySplitRow>, pub fee_rate: u64, pub address: UserAddress }
pub struct PerpFeePricing { pub multiplier: Option<f64>, pub maker_only: bool }
pub struct PerpFeeRequest<'a> {
    pub user: UserAddress, pub notional: u64, pub cross: bool, pub builder: Option<&'a BuilderOrder>, pub mode: u8, pub pricing: PerpFeePricing,
}
pub struct FeeTracker { pub rates: [f64; 4], pub cell: std::cell::Cell<u64> }
impl FeeTracker {
    #[inline(never)]
    pub fn perp_fee_breakdown(&self, req: &PerpFeeRequest) -> FeeBreakdown {
        let m = req.pricing.multiplier.unwrap_or(0.0);
        let lane = if req.cross { self.rates[0] } else { self.rates[1] };
        let debit = req.notional.wrapping_add(self.cell.get()).wrapping_add(req.mode as u64);
        FeeBreakdown { referral: if req.pricing.maker_only { Some(ReferralCredit { amount: debit, recipient: req.user }) } else { None },
            builder: black_box(None), debit, rebate: (m * lane) as u64, trial: 0, split: [req.builder.is_some() as i64; 2] }
    }
}
pub struct OrderFee<'a> { pub builder: Option<&'a BuilderOrder>, pub asset: u64, pub tracker: &'a FeeTracker, pub user: UserAddress, pub mode: u8, pub cross: bool }

impl PerpDex {
    pub fn new(deployer: Option<String>) -> Self {
        PerpDex { _before: [0; 111], deployer, _gap: [0; 6], settings: IndexMap::new(), kind: DexKind::A, _after: [0; 30] }
    }
    pub fn asset_limit(&self, asset: u64) -> Option<Limit> {
        if self.deployer.is_none() { return None; }
        if matches!(self.kind, DexKind::B) {
            Some(self.settings.get(&asset).copied().unwrap_or_default().limit)
        } else {
            Some(Limit { value: 5.0, mode: Mode::A })
        }
    }
    pub fn pricing(&self, asset: u64) -> PerpFeePricing {
        let Some(l) = self.asset_limit(asset) else { return PerpFeePricing { multiplier: None, maker_only: false } };
        PerpFeePricing { multiplier: Some(l.value), maker_only: l.mode == Mode::A }
    }
    #[inline(never)]
    pub fn resting_fee_rate(&self, order: OrderFee) -> f64 {
        let OrderFee { cross, builder, asset, mode, tracker, .. } = order;
        let pricing = self.pricing(asset);
        let fees = tracker.perp_fee_breakdown(&PerpFeeRequest { user: order.user, notional: 1_000_000_000, cross, builder, mode, pricing });
        let debit = fees.debit;
        drop(fees);
        debit as f64 / 1e9
    }
}


/// Per-dex view whose first field is the deployer: 0x449d7f0 receives a pointer to it.
#[repr(C)]
pub struct DexCore {
    pub deployer: Option<String>,
    _gap: [u64; 6],
    pub settings: IndexMap<u64, AssetSetting>,
    pub kind: DexKind,
}
const DEFAULT_SETTING: AssetSetting = AssetSetting { limit: Limit { value: 1.0, mode: Mode::B }, until: None };
const NON_B: AssetSetting = AssetSetting { limit: Limit { value: 5.0, mode: Mode::A }, until: None };
impl DexCore {
    #[inline(never)]
    pub fn asset_setting(&self, asset: u64) -> Option<AssetSetting> {
        if self.deployer.is_none() { return None; }
        if matches!(self.kind, DexKind::B) {
            Some(self.settings.get(&asset).copied().unwrap_or_default())
        } else {
            Some(NON_B)
        }
    }
}
/// these instantiations reproduce that. They are harness scaffolding and not claimed.
#[inline(never)]
fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    let g: fn(&DexCore, u64) -> Option<AssetSetting> = black_box(DexCore::asset_setting);
    let dc = DexCore { deployer: Some(String::new()), _gap: [0; 6], settings: IndexMap::new(), kind: DexKind::B };
    black_box(black_box(g)(&dc, black_box(3)));
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(AssetSetting, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let d = PerpDex::new(Some(String::new()));
    let t = FeeTracker { rates: [0.0; 4], cell: Default::default() };
    let f: fn(&PerpDex, OrderFee) -> f64 = PerpDex::resting_fee_rate;
    black_box(black_box(f)(&d, OrderFee { builder: None, asset: black_box(1), tracker: &t, user: [black_box(0); 20], mode: 1, cross: true }));
}

