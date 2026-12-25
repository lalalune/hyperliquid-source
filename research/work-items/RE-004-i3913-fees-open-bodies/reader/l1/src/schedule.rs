//! The fee schedule as the replies show it, #115 `0x2ed6590`.
use crate::{FeeTracker, MmTier, Rates, StakingTier, VipTier};

pub struct VipRow {
    ntl_cutoff: f64,
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
}
pub struct MmRow {
    fraction: f64,
    add: f64,
}
#[cfg(not(any(z9, z10)))]
#[cfg_attr(z1, derive(Default))]
pub struct StakingRow {
    bps: f64,
    discount: f64,
}
#[cfg(any(z9, z10))]
#[derive(Clone, Copy, Default)]
pub struct StakingRow([f64; 2]);
pub struct Tiers {
    vip: Vec<VipRow>,
    mm: Vec<MmRow>,
}
pub struct Schedule {
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
    tiers: Tiers,
    referral: f64,
    staking: Vec<StakingRow>,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Schedule, tiers) == 0 && offset_of!(Schedule, staking) == 0x30);
    assert!(offset_of!(Schedule, cross) == 0x48 && offset_of!(Schedule, referral) == 0x68 && size_of::<Schedule>() == 0x70);
};
impl From<&VipTier> for VipRow {
    fn from(tier: &VipTier) -> Self {
        Self {
            ntl_cutoff: tier.cutoff as f64 / 1e6,
            cross: tier.rates.cross,
            add: tier.rates.add,
            spot_cross: tier.rates.spot_cross,
            spot_add: tier.rates.spot_add,
        }
    }
}
impl From<&MmTier> for MmRow {
    fn from(tier: &MmTier) -> Self {
        Self { fraction: tier.fraction, add: tier.add }
    }
}
impl From<&StakingTier> for StakingRow {
    fn from(tier: &StakingTier) -> Self {
        #[cfg(not(any(z9, z10)))]
        return Self { bps: tier.bps, discount: tier.discount };
        #[cfg(any(z9, z10))]
        Self([tier.bps, tier.discount])
    }
}
#[cfg(not(any(z1, z2, z3, z4, z5, z9, z10)))]
#[inline]
fn first() -> StakingRow {
    StakingRow { bps: 0.0, discount: 0.0 }
}
#[cfg(z9)]
#[inline]
fn first() -> StakingRow {
    StakingRow([0.0; 2])
}
#[cfg(z10)]
#[inline]
fn first() -> StakingRow {
    const FIRST: StakingRow = StakingRow([0.0; 2]);
    FIRST
}
#[cfg(z1)]
#[inline]
fn first() -> StakingRow {
    StakingRow::default()
}
#[cfg(z2)]
#[inline]
fn first() -> StakingRow {
    const FIRST: StakingRow = StakingRow { bps: 0.0, discount: 0.0 };
    FIRST
}
#[cfg(z3)]
#[inline]
fn first() -> StakingRow {
    StakingRow::from(&StakingTier { bps: 0.0, discount: 0.0 })
}
#[cfg(z5)]
#[inline]
fn first() -> StakingRow {
    static FIRST: StakingRow = StakingRow { bps: 0.0, discount: 0.0 };
    let StakingRow { bps, discount } = FIRST;
    StakingRow { bps, discount }
}
/// The rows of the reply: no stake, then the rows of the tracker.
#[cfg(any(z6, z7))]
fn rows(tiers: &[StakingTier]) -> impl Iterator<Item = StakingRow> + '_ {
    std::iter::once(StakingRow { bps: 0.0, discount: 0.0 }).chain(tiers.iter().map(Into::into))
}
#[cfg(z7)]
fn staking(tiers: &[StakingTier]) -> Vec<StakingRow> {
    rows(tiers).collect()
}
#[cfg(z8)]
fn staking(tiers: &[StakingTier]) -> Vec<StakingRow> {
    Some(StakingRow { bps: 0.0, discount: 0.0 }).into_iter().chain(tiers.iter().map(Into::into)).collect()
}
#[cfg(z4)]
#[inline]
fn first() -> StakingRow {
    const FIRST: [f64; 2] = [0.0; 2];
    let [bps, discount] = FIRST;
    StakingRow { bps, discount }
}
impl FeeTracker {
    /// `0x2ed6590`. The first staking row has no stake and no discount.
    #[inline(never)]
    pub fn schedule(&self) -> Schedule {
        #[cfg(y1)]
        return self.into();
        #[cfg(y2)]
        {
            let Rates { cross, add, spot_cross, spot_add } = self.base;
            let tiers = Tiers { vip: self.vip.iter().map(Into::into).collect(), mm: self.mm.iter().map(Into::into).collect() };
            let referral = self.referral;
            let staking = std::iter::once(first()).chain(self.staking.iter().map(Into::into)).collect();
            return Schedule { cross, add, spot_cross, spot_add, tiers, referral, staking };
        }
        #[cfg(y3)]
        {
            let mut staking = vec![first()];
            staking.extend(self.staking.iter().map(StakingRow::from));
            return Schedule { cross: self.base.cross, add: self.base.add, spot_cross: self.base.spot_cross, spot_add: self.base.spot_add, tiers: self.into(), referral: self.referral, staking };
        }
        #[cfg(not(any(y1, y2, y3)))]
        Schedule {
            cross: self.base.cross, add: self.base.add, spot_cross: self.base.spot_cross, spot_add: self.base.spot_add,
            tiers: Tiers { vip: self.vip.iter().map(Into::into).collect(), mm: self.mm.iter().map(Into::into).collect() },
            referral: self.referral,
#[cfg(z6)]
            staking: rows(&self.staking).collect(),
            #[cfg(any(z7, z8))]
            staking: staking(&self.staking),
            #[cfg(z11)]
            staking: std::iter::once(StakingTier { bps: 0.0, discount: 0.0 }).chain(self.staking.iter().copied()).map(|t| (&t).into()).collect(),
            #[cfg(z12)]
            staking: std::iter::once(StakingTier { bps: 0.0, discount: 0.0 }).chain(self.staking.iter().cloned()).map(|t| StakingRow { bps: t.bps, discount: t.discount }).collect(),
            #[cfg(z13)]
            staking: { let rest = self.staking.iter().map(Into::into); std::iter::once(first()).chain(rest).collect() },
            #[cfg(z14)]
            staking: { let rest = self.staking.iter(); std::iter::once((0.0, 0.0)).chain(rest.map(|t| (t.bps, t.discount))).map(|(bps, discount)| StakingRow { bps, discount }).collect() },
            #[cfg(z15)]
            staking: { let tiers = &self.staking; let mut rows = Vec::new(); rows.extend(std::iter::once(first()).chain(tiers.iter().map(Into::into))); rows },
            #[cfg(z16)]
            staking: Iterator::chain([first()].into_iter().next().into_iter(), self.staking.iter().map(Into::into)).collect(),
            #[cfg(z17)]
            staking: { const FIRST: Option<StakingRow> = Some(StakingRow { bps: 0.0, discount: 0.0 }); FIRST.into_iter().chain(self.staking.iter().map(Into::into)).collect() },
            #[cfg(z18)]
            staking: { const FIRST: StakingRow = StakingRow { bps: 0.0, discount: 0.0 }; Some(FIRST).into_iter().chain(self.staking.iter().map(Into::into)).collect() },
            #[cfg(z19)]
            staking: std::iter::once(StakingRow { bps: 0.0, discount: 0.0 }).chain(self.staking.iter().map(Into::into)).collect(),
            #[cfg(z20)]
            staking: { const FIRST: Option<StakingRow> = Some(StakingRow { bps: 0.0, discount: 0.0 }); let tiers = self.staking.iter().map(Into::into); FIRST.into_iter().chain(tiers).collect() },
            #[cfg(not(any(z17, z18, z19, z20, z6, z7, z8, z11, z12, z13, z14, z15, z16)))]
            staking: std::iter::once(first()).chain(self.staking.iter().map(Into::into)).collect(),
        }
    }
}
#[cfg(y3)]
impl From<&FeeTracker> for Tiers {
    fn from(fees: &FeeTracker) -> Self {
        Self { vip: fees.vip.iter().map(Into::into).collect(), mm: fees.mm.iter().map(Into::into).collect() }
    }
}
#[cfg(y1)]
impl From<&FeeTracker> for Schedule {
    fn from(fees: &FeeTracker) -> Self {
        Self {
            cross: fees.base.cross, add: fees.base.add, spot_cross: fees.base.spot_cross, spot_add: fees.base.spot_add,
            tiers: Tiers { vip: fees.vip.iter().map(Into::into).collect(), mm: fees.mm.iter().map(Into::into).collect() },
            referral: fees.referral,
            staking: std::iter::once(first()).chain(fees.staking.iter().map(Into::into)).collect(),
        }
    }
}
