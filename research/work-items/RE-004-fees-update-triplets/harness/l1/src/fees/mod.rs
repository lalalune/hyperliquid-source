//! Fee tracker: the parts the per-user selection reads. Names follow the FeeTracker readers and are inferences.
use crate::qtys::impl_ntl::Ntl;
use crate::scaled_vlm::Vlm;
use base::{L1Map, RateKind, RateKindIter, User};
use chrono::{NaiveDate, TimeDelta};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Default)]
pub struct RateMap<T> {
    pub cross: T,
    pub add: T,
    pub spot_cross: T,
    pub spot_add: T,
}

impl<T: Copy> RateMap<T> {
    pub fn get(&self, kind: RateKind) -> &T {
        match kind {
            RateKind::Cross => &self.cross,
            RateKind::Add => &self.add,
            RateKind::SpotCross => &self.spot_cross,
            RateKind::SpotAdd => &self.spot_add,
        }
    }
    pub fn get_mut(&mut self, kind: RateKind) -> &mut T {
        match kind {
            RateKind::Cross => &mut self.cross,
            RateKind::Add => &mut self.add,
            RateKind::SpotCross => &mut self.spot_cross,
            RateKind::SpotAdd => &mut self.spot_add,
        }
    }
    pub fn any(&self) -> bool
    where
        T: PartialEq + Default,
    {
        *self != Self::default()
    }
    #[inline]
    pub fn map<U>(&self, f: impl Fn(T) -> U) -> RateMap<U> {
        RateMap {
            cross: f(self.cross),
            add: f(self.add),
            spot_cross: f(self.spot_cross),
            spot_add: f(self.spot_add),
        }
    }
    #[inline]
    pub fn zip<U>(&self, b: &Self, f: impl Fn(T, T) -> U) -> RateMap<U> {
        RateMap {
            cross: f(self.cross, b.cross),
            add: f(self.add, b.add),
            spot_cross: f(self.spot_cross, b.spot_cross),
            spot_add: f(self.spot_add, b.spot_add),
        }
    }
}

#[repr(C)]
pub struct VipTier {
    pub rates: RateMap<f64>,
    pub ntl_cutoff: u64,
    pub scale: f64,
}

#[repr(C)]
pub struct MmTier {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

#[repr(C)]
pub struct StakingTier {
    pub bps_of_max_supply: f64,
    pub discount: f64,
}

#[derive(Clone, Copy, PartialEq)]
pub struct Bps(pub f64);

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Trial {
    pub rates: RateMap<f64>,
    pub without: RateMap<f64>,
    pub end: NaiveDate,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct UserFees {
    pub rates: RateMap<f64>,
    pub staked: Bps,
    pub trial: Option<Trial>,
    pub scale: f64,
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum TrialEnd {
    Expired,
    NotUseful,
}

#[repr(C)]
pub struct FeeUpdate {
    pub ended: Option<TrialEnd>,
    pub on: Option<NaiveDate>,
    pub fees: UserFees,
    pub user: User,
}

#[repr(C)]
pub struct FeeTracker {
    pub vip: Vec<VipTier>,
    pub mm: Vec<MmTier>,
    pub staking: Vec<StakingTier>,
    pub destinations: L1Map<User, f64>,
    pub rates: RateMap<f64>,
    pub pad: [u64; 4],
    pub flags: [u8; 4],
    pub double_spot: bool,
    pub users: L1Map<User, UserFees>,
}

impl FeeTracker {
    /// Stands for the reader at 0x3c18260, which has its own packet.
    #[inline(never)]
    pub fn user_fees(&self, user: User) -> UserFees {
        match self.users.get(&user) {
            Some(x) => *x,
            None => UserFees {
                rates: self.rates,
                staked: Bps(0.0),
                trial: None,
                scale: 1.0,
            },
        }
    }

    #[inline]
    fn staking_discount(&self, staked: Bps) -> f64 {
        self.staking
            .iter()
            .take_while(|t| !(t.bps_of_max_supply > staked.0))
            .fold(0.0, |_, t| t.discount)
    }

    #[inline]
    pub fn discounted(&self, rates: &RateMap<f64>, staked: Bps) -> RateMap<f64> {
        let discount = self.staking_discount(staked);
        let scale = |x: f64| if x > 0.0 { x * (1.0 - discount) } else { x };
        RateMap {
            cross: scale(rates.cross),
            add: scale(rates.add),
            spot_cross: scale(rates.spot_cross),
            spot_add: scale(rates.spot_add),
        }
    }

    #[inline(always)]
    pub fn select(&self, rates: &mut RateMap<f64>, vlm: Vlm, exchange_add: Ntl) -> f64 {
        let mut scale = 1.0;
        for tier in self.vip.iter().rev() {
            if vlm.total().0 >= tier.ntl_cutoff / 10_000 {
                for kind in RateKindIter::default() {
                    *rates.get_mut(kind) = rates.get(kind).min(*tier.rates.get(kind));
                }
                scale = tier.scale;
                break;
            }
        }
        for tier in self.mm.iter().rev() {
            if vlm.add.0 >= to_u64(tier.maker_fraction_cutoff * exchange_add.0 as f64) {
                rates.add = rates.add.min(tier.add);
                rates.spot_add = rates.spot_add.min(tier.add);
                break;
            }
        }
        scale
    }
}

#[inline]
fn to_u64(x: f64) -> u64 {
    let x = if !x.is_finite() {
        0.0
    } else if x < 0.0 || x > u64::MAX as f64 {
        x.clamp(0.0, u64::MAX as f64)
    } else {
        x
    };
    x as u64
}

/// The window at 0x3674670 (RE-004-fees-rolling-pair).
pub trait Accrue: Copy + Default {
    fn accrue(&mut self, b: Self);
}
impl Accrue for Vlm {
    fn accrue(&mut self, b: Self) {
        Vlm::accrue(self, b)
    }
}

#[inline(never)]
pub fn window<T: Accrue>(rows: &L1Map<NaiveDate, T>, today: NaiveDate, days: u32) -> T {
    let mut total = T::default();
    for d in 1..=days {
        if let Some(row) = rows.get(&(today - TimeDelta::days(d as i64))) {
            total.accrue(*row);
        }
    }
    total
}
