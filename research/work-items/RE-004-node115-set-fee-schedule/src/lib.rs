//! Node #115 `set_fee_schedule` at 0x3c18a80. Names are inferred.
#![forbid(unsafe_code)]
mod check;
pub mod l1_map;
#[cfg(test)]
mod tests;

use check::valid;
use l1_map::L1Map;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// Copied one field at a time in the target, so `clone` is not a whole-value copy here.
#[derive(Debug, PartialEq)]
pub struct Rates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

impl Rates {
    #[inline(always)]
    fn each(&self, f: impl Fn(f64) -> f64) -> Self {
        Self {
            cross: f(self.cross),
            add: f(self.add),
            spot_cross: f(self.spot_cross),
            spot_add: f(self.spot_add),
        }
    }
}

impl Clone for Rates {
    #[inline(always)]
    fn clone(&self) -> Self {
        self.each(|rate| rate)
    }
}

#[derive(Clone, Debug)]
pub struct VipTier {
    pub rates: Rates,
    pub cutoff: u64,
    pub extra: f64,
}

#[derive(Clone, Debug)]
pub struct MakerTier {
    pub cutoff: f64,
    pub add: f64,
}

#[derive(Clone, Debug)]
pub struct Tiers {
    pub vip: Vec<VipTier>,
    pub maker: Vec<MakerTier>,
}

#[derive(Clone, Debug)]
pub struct Weights {
    pub map: L1Map<Address, u64>,
}

#[derive(Clone, Debug)]
pub struct Stake {
    pub rows: Vec<(f64, f64)>,
}

#[derive(Clone, Debug)]
pub struct Schedule {
    pub rates: Rates,
    pub tiers: Tiers,
    pub referral: f64,
    pub burn: f64,
    pub treasury: Address,
    pub weights: Weights,
    pub stake: Stake,
    pub enabled: bool,
}

/// The fields to replace. An absent field keeps its value.
#[derive(Default)]
pub struct Update {
    pub rates: Option<Rates>,
    pub tiers: Option<Tiers>,
    pub referral: Option<f64>,
    pub treasury: Option<Address>,
    pub burn: Option<f64>,
    pub weights: Option<Weights>,
    pub stake: Option<Stake>,
    pub enabled: Option<bool>,
}

/// `First` and `Last` only fix the tag range, size and alignment.
#[repr(u16)]
pub enum Failure {
    First = 0,
    InvalidSchedule = 0xa1,
    Last(u128, [u64; 10]) = 0x1a1,
}

/// Replaces the supplied fields, but only if the whole new schedule is valid.
pub fn set_fee_schedule(schedule: &mut Schedule, update: Update) -> Result<(), Failure> {
    let new = {
        let mut new = schedule.clone();
        let Update { rates, tiers, referral, treasury, burn, weights, stake, enabled } = update;
        if let Some(rates) = rates {
            new.rates = rates;
        }
        if let Some(tiers) = tiers {
            new.tiers = tiers;
        }
        if let Some(referral) = referral {
            new.referral = referral;
        }
        if let Some(treasury) = treasury {
            new.treasury = treasury;
        }
        if let Some(burn) = burn {
            new.burn = burn;
        }
        if let Some(weights) = weights {
            new.weights = weights;
        }
        if let Some(stake) = stake {
            new.stake = stake;
        }
        if let Some(enabled) = enabled {
            new.enabled = enabled;
        }
        new
    };
    if valid(&new) {
        *schedule = new;
        Ok(())
    } else {
        Err(Failure::InvalidSchedule)
    }
}

/// Second users of the map code, for reproduction only.
pub fn set_weight(map: &mut L1Map<Address, u64>, key: Address, weight: u64) -> Option<u64> {
    map.insert(key, weight)
}

pub fn remove_weight(map: &mut L1Map<Address, u64>, key: &Address) -> Option<u64> {
    map.remove(key)
}
