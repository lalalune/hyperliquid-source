//! Acceptance test of a complete fee schedule. Field names follow the FeeTracker readers and are inferences;
//! the order in memory is what #115 reads.
use base::{L1Map, RateKind, RateKindIter};
use std::sync::LazyLock;

pub type User = [u8; 20];

/// One value per kind of rate.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RateMap<T> {
    pub cross: T,
    pub add: T,
    pub spot_cross: T,
    pub spot_add: T,
}

impl<T> RateMap<T> {
    fn get(&self, kind: RateKind) -> &T {
        match kind {
            RateKind::Cross => &self.cross,
            RateKind::Add => &self.add,
            RateKind::SpotCross => &self.spot_cross,
            RateKind::SpotAdd => &self.spot_add,
        }
    }
    fn get_mut(&mut self, kind: RateKind) -> &mut T {
        match kind {
            RateKind::Cross => &mut self.cross,
            RateKind::Add => &mut self.add,
            RateKind::SpotCross => &mut self.spot_cross,
            RateKind::SpotAdd => &mut self.spot_add,
        }
    }
    fn values(&self) -> [&T; 4] {
        [&self.cross, &self.add, &self.spot_cross, &self.spot_add]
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

#[repr(C)]
pub struct FeeSchedule {
    pub vip: Vec<VipTier>,
    pub mm: Vec<MmTier>,
    pub staking: Vec<StakingTier>,
    pub destinations: L1Map<User, f64>,
    pub rates: RateMap<f64>,
    pub referral_discount: f64,
    pub referrer_keep: f64,
}

#[repr(C)]
struct Solvency<'a> {
    vip_adds: &'a Vec<f64>,
    mm_adds: &'a Vec<f64>,
    vip_crosses: &'a Vec<f64>,
    add: f64,
    cross: f64,
    discounts: [f64; 4],
}

/// Stands for the build mode at 0x64f01c0. #115 addresses it without the GOT, so it sits next to its reader here.
/// The value and its initialiser are placeholders.
static BUILD_MODE: LazyLock<[u64; 3]> = LazyLock::new(|| std::hint::black_box([0; 3]));

const TICK: f64 = 1e-4;
const FEE_SCALES: [f64; 6] = [1.0, 0.2, 6.0, 0.1, 2.0, 40.0];

/// Every value is at most the one before it.
fn never_rises(values: &[f64]) -> bool {
    values.windows(2).all(|w| !(w[1] > w[0]))
}

/// Every value is above the one before it. The control asks the same question with `any`.
#[cfg(not(feature = "any_cutoff"))]
macro_rules! always_rises {
    ($values:expr) => {
        $values.windows(2).all(|w| !(w[0] >= w[1]))
    };
}
#[cfg(feature = "any_cutoff")]
macro_rules! always_rises {
    ($values:expr) => {
        !$values.windows(2).any(|w| w[0] >= w[1])
    };
}

impl FeeSchedule {
    /// The first pass of 0x36a58d0. That body has its own packet (RE-004-node115-solvency-byte-match).
    #[inline(never)]
    fn net_fee_solvency(x: &Solvency<'_>) -> bool {
        let add = x.vip_adds.last().unwrap_or(&x.add).min(*x.mm_adds.last().unwrap_or(&x.add));
        let cross = *x.vip_crosses.last().unwrap_or(&x.cross);
        let net = x.discounts.iter().fold(cross, |net, discount| net * (1.0 - discount));
        if FEE_SCALES.iter().any(|scale| net.mul_add(*scale, add * scale) < 5e-6) {
            LazyLock::force(&BUILD_MODE);
            return false;
        }
        true
    }

    #[inline(never)]
    pub fn is_valid(&self) -> bool {
        let RateMap { cross, add, spot_cross, spot_add } = self.rates;
        let referral_discount = self.referral_discount;
        let referrer_keep = self.referrer_keep;
        let destinations = &self.destinations;

        // Column by column: the base rate first, then one entry per VIP tier.
        let mut rates =
            RateMap { cross: vec![cross], add: vec![add], spot_cross: vec![spot_cross], spot_add: vec![spot_add] };
        let mut cutoffs = vec![0u64];
        let mut scales = vec![1.0f64];
        for tier in &self.vip {
            let VipTier { ntl_cutoff, rates: tier_rates, scale } = tier;
            let (ntl_cutoff, tier_rates, scale) = (*ntl_cutoff, *tier_rates, *scale);
            for kind in RateKindIter::default() {
                rates.get_mut(kind).push(*tier_rates.get(kind));
            }
            cutoffs.push(ntl_cutoff);
            scales.push(scale);
        }
        let mut mm_adds = vec![add];
        let mut mm_spot_adds = vec![spot_add];
        mm_adds.extend(self.mm.iter().map(|t| t.add));
        mm_spot_adds.extend(self.mm.iter().map(|t| t.add));
        let mut mm_cutoffs = vec![0.0f64];
        mm_cutoffs.extend(self.mm.iter().map(|t| t.maker_fraction_cutoff));

        let good_staking = || {
            let mut last = StakingTier { bps_of_max_supply: 0.0, discount: 0.0 };
            for t in &self.staking {
                if !(t.bps_of_max_supply > last.bps_of_max_supply && t.discount > last.discount) {
                    return false;
                }
                last = StakingTier { bps_of_max_supply: t.bps_of_max_supply, discount: t.discount };
            }
            !(last.bps_of_max_supply > 5.0 || last.discount > 0.5)
        };
        let all_finite = rates
            .values()
            .into_iter()
            .flatten()
            .chain(&mm_adds)
            .chain(&mm_spot_adds)
            .chain(&scales)
            .chain(&mm_cutoffs)
            .chain(&[referral_discount, referrer_keep])
            .chain(destinations.iter().map(|(_, x)| x))
            .all(|x| x.is_finite());
        if !(all_finite
            && rates.values().into_iter().all(|v| never_rises(v))
            && never_rises(&mm_adds)
            && never_rises(&mm_spot_adds)
            && cutoffs.windows(2).all(|w| w[0] < w[1])
            && always_rises!(mm_cutoffs)
            && scales.windows(2).all(|w| !(w[1] > w[0]))
            && good_staking())
        {
            LazyLock::force(&BUILD_MODE);
            return false;
        }

        let staking_discount = match self.staking.last() {
            Some(t) => t.discount,
            None => 0.0,
        };
        if referral_discount < 0.0 || referral_discount > 1.0 {
            return false;
        }
        if referrer_keep < 0.0 || referrer_keep > 1.0 {
            return false;
        }
        let shares: f64 = destinations.iter().map(|(_, x)| *x).sum();
        if staking_discount > 1.0 || staking_discount < 0.0 {
            return false;
        }
        if shares > 1.0 {
            return false;
        }
        let discounts = [referral_discount, staking_discount, referrer_keep, referrer_keep];
        if !Self::net_fee_solvency(&Solvency {
            vip_adds: &rates.add,
            mm_adds: &mm_adds,
            vip_crosses: &rates.cross,
            add,
            cross,
            discounts,
        }) {
            return false;
        }
        if !Self::net_fee_solvency(&Solvency {
            vip_adds: &rates.spot_add,
            mm_adds: &mm_spot_adds,
            vip_crosses: &rates.spot_cross,
            add: spot_add,
            cross: spot_cross,
            discounts,
        }) {
            return false;
        }
        for &x in rates.cross.iter().chain(&rates.spot_cross) {
            if x < 0.0 || x > 0.001 {
                return false;
            }
            if x > 0.0 && x < TICK {
                return false;
            }
        }
        for &x in rates.add.iter().chain(&mm_adds).chain(&rates.spot_add).chain(&mm_spot_adds) {
            if x.abs() > 0.001 {
                return false;
            }
            if x > 0.0 && x < TICK {
                return false;
            }
        }
        true
    }
}
