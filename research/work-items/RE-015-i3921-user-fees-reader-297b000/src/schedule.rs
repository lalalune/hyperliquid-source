//! Model of the schedule returned by 0x2ed6590. Only its caller is compared.
#![allow(dead_code)]
use crate::{FeeTracker, MmTier, StakingTier, VipTier};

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
pub struct StakingRow {
    bps: f64,
    discount: f64,
}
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
    assert!(
        offset_of!(Schedule, cross) == 0x48
            && offset_of!(Schedule, referral) == 0x68
            && size_of::<Schedule>() == 0x70
    );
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
        Self {
            fraction: tier.fraction,
            add: tier.add,
        }
    }
}
impl From<&StakingTier> for StakingRow {
    fn from(tier: &StakingTier) -> Self {
        Self {
            bps: tier.bps,
            discount: tier.discount,
        }
    }
}
impl FeeTracker {
    #[inline(never)]
    pub fn schedule(&self) -> Schedule {
        let first = StakingRow {
            bps: 0.0,
            discount: 0.0,
        };
        Schedule {
            cross: self.base.cross,
            add: self.base.add,
            spot_cross: self.base.spot_cross,
            spot_add: self.base.spot_add,
            tiers: Tiers {
                vip: self.vip.iter().map(Into::into).collect(),
                mm: self.mm.iter().map(Into::into).collect(),
            },
            referral: self.referral,
            staking: std::iter::once(first)
                .chain(self.staking.iter().map(Into::into))
                .collect(),
        }
    }
}
