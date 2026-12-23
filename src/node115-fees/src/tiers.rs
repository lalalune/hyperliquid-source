//! Node #115 fee schedule tiers (VIP volume tiers, MM maker-fraction tiers,
//! staking discount tiers, referral discounts/rebates, spot vs perp rates,
//! and builder fee approval/splits).
//!
//! Binary evidence:
//! - `.rodata` `0x5c92f9` / `0x5f67be`: `struct FeeSchedule` (8 fields: `rates`, `tiers`,
//!   `referral_discount`, `referrer_keep`, `destination`, `extra_destination_fractions`,
//!   `stake_discount_tiers`, `weigh_spot_volume_double`).
//! - `.rodata` `0x5e67c1` / `0x641b7a`: `perpCrossBaseRate`, `perpAddBaseRate`,
//!   `spotCrossBaseRate`, `spotAddBaseRate`, `ntlCutoff`, `cross`, `add`, `spotCross`,
//!   `spotAdd`, `vip`, `mm`, `userCrossRate`, `userAddRate`, `userSpotCrossRate`,
//!   `userSpotAddRate`, `activeReferralDiscount`.
//! - `.rodata` `0x5c94e6` / `0x5f70ab`: `struct StakeDiscount` (`bps_of_max_supply_staked`,
//!   `discount`), `struct StakeDiscountTiers`.
//! - `.rodata` `0x5e6ca4`: `struct ApproveBuilderFeeAction` (`maxFeeRate`),
//!   `0x5c967a`: `collected_builder_fees`, `total_fees_collected`, `total_spot_fees_collected`.
//! - `node115-fee-schedule-compose`: enforces exact `#115` schedule monotonicity,
//!   staking bounds (`<= 5.0`, `<= 0.5`), range bounds (`[0.0, 1.0]`), extra destination sum
//!   (`<= 1.0`), and rate windows (`cross` in `{0} U [0.0001, 0.001]`, `add` in `[-0.001, 0] U [0.0001, 0.001]`).

use std::collections::BTreeMap;

use crate::UserAddress;
use crate::selection::{self, FeeState, MmRow, SelectionRefusal, StakeRow, TierTables, VipRow};
use node115_assets::qtys::OverflowSink;
use node115_fee_schedule_compose as compose;

/// Base maker/taker rates for perp and spot markets (`0x5e67c1`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BaseFeeRates {
    pub perp_cross: f64,
    pub perp_add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

impl BaseFeeRates {
    #[inline]
    pub const fn as_array(self) -> [f64; 4] {
        [self.perp_cross, self.perp_add, self.spot_cross, self.spot_add]
    }
}

/// Volume-qualified VIP tier (`0x641b7a`: `ntlCutoff`, `cross`, `add`, `spotCross`, `spotAdd`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VipFeeTier {
    pub ntl_cutoff: u64,
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
    /// The binary64 at row offset 40 (`+0x28`, `node115-fee-schedule-compose::Tier::tail`: `<= 1.0`,
    /// non-increasing), `staking_keep_frac_for_referrer`, which the selection stores as the
    /// record factor (`0x54c2af0`).
    pub tail: f64,
}

/// Maker-fraction rebate tier (`0x641b7a`: `mm` -> `maker_fraction_cutoff`, `add`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MmFeeTier {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

/// Staking discount tier (`0x5f70ab`: `bps_of_max_supply_staked`, `discount`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StakeDiscountTier {
    pub bps_of_max_supply_staked: f64,
    pub discount: f64,
}

/// Full `#115` 8-field `struct FeeSchedule` (`0x5c92f9`).
#[derive(Clone, Debug, PartialEq)]
pub struct FeeSchedule {
    pub rates: BaseFeeRates,
    pub vip_tiers: Vec<VipFeeTier>,
    pub mm_tiers: Vec<MmFeeTier>,
    pub referral_discount: f64,
    pub referrer_keep: f64,
    pub destination: UserAddress,
    pub extra_destination_fractions: Vec<(UserAddress, f64)>,
    pub stake_discount_tiers: Vec<StakeDiscountTier>,
    pub weigh_spot_volume_double: bool,
}

impl FeeSchedule {
    /// Validate this schedule against `#115` `node115-fee-schedule-compose::evaluate`.
    pub fn validate(&self) -> compose::Outcome {
        let tiers: Vec<compose::Tier> = self
            .vip_tiers
            .iter()
            .map(|t| compose::Tier {
                values: [t.cross, t.add, t.spot_cross, t.spot_add],
                cutoff: t.ntl_cutoff,
                tail: t.tail,
            })
            .collect();
        let secondary: Vec<compose::Secondary> = self
            .mm_tiers
            .iter()
            .map(|m| compose::Secondary {
                first: m.maker_fraction_cutoff,
                second: m.add,
            })
            .collect();
        let stake_pairs: Vec<(f64, f64)> = self
            .stake_discount_tiers
            .iter()
            .map(|s| (s.bps_of_max_supply_staked, s.discount))
            .collect();
        let extra_values: Vec<f64> = self
            .extra_destination_fractions
            .iter()
            .map(|&(_, f)| f)
            .collect();
        let sched = compose::Schedule {
            seeds: self.rates.as_array(),
            tiers: &tiers,
            secondary: &secondary,
            stake_pairs: &stake_pairs,
            extra_values: &extra_values,
            ranges: [self.referral_discount, self.referrer_keep],
        };
        compose::evaluate(&sched, |_, _, _| true)
    }

    /// Schedule gates and the numerical first pass of both solvency checks.
    /// The caller at 0x36a2e1c and 0x36a2eba duplicates schedule +0x90
    /// into both trailing slots. The legacy argument remains for callers of
    /// the existing API and cannot override either slot. The subsequent
    /// traversal at 0x457cbf0 is outside this projection.
    pub fn validate_with_solvency(&self, _trial_discount: f64) -> compose::Outcome {
        self.validate_with_traversal(|_, _| 2)
    }

    /// Include the result of each reached 0x457cbf0 traversal in schedule order.
    /// The callback supplies its normal-return tag, with diagnostic ownership
    /// and native scheduling outside this numerical interface.
    pub fn validate_with_traversal(
        &self,
        mut traverse: impl FnMut(compose::FloorSide, crate::solvency::SolvencyTraversal) -> u64,
    ) -> compose::Outcome {
        let tiers: Vec<compose::Tier> = self
            .vip_tiers
            .iter()
            .map(|t| compose::Tier {
                values: [t.cross, t.add, t.spot_cross, t.spot_add],
                cutoff: t.ntl_cutoff,
                tail: t.tail,
            })
            .collect();
        let secondary: Vec<compose::Secondary> = self
            .mm_tiers
            .iter()
            .map(|m| compose::Secondary {
                first: m.maker_fraction_cutoff,
                second: m.add,
            })
            .collect();
        let stake_pairs: Vec<(f64, f64)> = self
            .stake_discount_tiers
            .iter()
            .map(|s| (s.bps_of_max_supply_staked, s.discount))
            .collect();
        let extra_values: Vec<f64> = self
            .extra_destination_fractions
            .iter()
            .map(|&(_, f)| f)
            .collect();
        let sched = compose::Schedule {
            seeds: self.rates.as_array(),
            tiers: &tiers,
            secondary: &secondary,
            stake_pairs: &stake_pairs,
            extra_values: &extra_values,
            ranges: [self.referral_discount, self.referrer_keep],
        };
        let perp_vip_adds: Vec<f64> = self.vip_tiers.iter().map(|t| t.add).collect();
        let perp_vip_crosses: Vec<f64> = self.vip_tiers.iter().map(|t| t.cross).collect();
        let spot_vip_adds: Vec<f64> = self.vip_tiers.iter().map(|t| t.spot_add).collect();
        let spot_vip_crosses: Vec<f64> = self.vip_tiers.iter().map(|t| t.spot_cross).collect();
        let mm_adds: Vec<f64> = self.mm_tiers.iter().map(|m| m.add).collect();
        compose::evaluate(&sched, |side, _, max_stake_discount| {
            let (vip_adds, vip_crosses, base_add, base_cross) = match side {
                compose::FloorSide::First => (
                    perp_vip_adds.as_slice(),
                    perp_vip_crosses.as_slice(),
                    self.rates.perp_add,
                    self.rates.perp_cross,
                ),
                compose::FloorSide::Second => (
                    spot_vip_adds.as_slice(),
                    spot_vip_crosses.as_slice(),
                    self.rates.spot_add,
                    self.rates.spot_cross,
                ),
            };
            crate::solvency::check_with_traversal(
                crate::solvency::SolvencyCheckInputs {
                    vip_adds,
                    mm_adds: &mm_adds,
                    vip_crosses,
                    base_add,
                    base_cross,
                    max_staking_discount: max_stake_discount,
                    referral_discount: self.referral_discount,
                    trial_discount: self.referrer_keep,
                    referrer_keep: self.referrer_keep,
                },
                |capture| traverse(side, capture),
            )
        })
    }

    /// Selects a user's fee record with [`selection::select_state`] (`0x54c31c1..0x54c3d3f`,
    /// no-trial path) over this schedule's tables: each [`VipFeeTier`] is a 48-byte VIP row (four
    /// rates, `ntl_cutoff` at `+0x20`, `tail` at `+0x28`), each [`MmFeeTier`] a 16-byte MM row,
    /// each [`StakeDiscountTier`] a stake row, and `rates` the base rates (tracker
    /// `+0x68..+0x88`). The referral discount is not part of the record: the quote applies it
    /// ([`selection::quote_standard_perp`]). See `RE-004-node115-fee-tier-selection-115`.
    ///
    /// `lanes` is the user's 14-day `(add, cross)` volume: lane 0 is the maker volume, the only
    /// lane compared with the MM rows, and lane 1 the taker volume
    /// ([`selection::credited_lane`]). `exchange_lane0` is the exchange-wide lane 0, which only
    /// the side 1 writer call credits.
    pub fn select_state(
        &self,
        lanes: (u64, u64),
        exchange_lane0: u64,
        level: f64,
        old: &FeeState,
        sink: &mut impl OverflowSink,
    ) -> Result<FeeState, SelectionRefusal> {
        let vip: Vec<VipRow> = self
            .vip_tiers
            .iter()
            .map(|t| VipRow {
                rates: [t.cross, t.add, t.spot_cross, t.spot_add],
                ntl_cutoff: t.ntl_cutoff,
                staking_keep_frac_for_referrer: t.tail,
            })
            .collect();
        let mm: Vec<MmRow> = self
            .mm_tiers
            .iter()
            .map(|t| MmRow {
                maker_fraction_cutoff: t.maker_fraction_cutoff,
                add: t.add,
            })
            .collect();
        let stake: Vec<StakeRow> = self
            .stake_discount_tiers
            .iter()
            .map(|t| StakeRow {
                bps_of_max_supply_staked: t.bps_of_max_supply_staked,
                discount: t.discount,
            })
            .collect();
        let tables = TierTables {
            base: self.rates.as_array(),
            vip: &vip,
            mm: &mm,
            stake: &stake,
        };
        selection::select_state(&tables, lanes, exchange_lane0, level, old, sink)
    }
}

/// Per-user builder fee approval registry (`ApproveBuilderFeeAction` `0x5e6ca4`,
/// `collected_builder_fees` `0x5c967a`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BuilderFeeRegistry {
    /// Approved maximum fee rate (in decimal fraction, e.g. `0.001` = 10 bps) per `(user, builder)`.
    pub approvals: BTreeMap<(UserAddress, UserAddress), f64>,
    /// Cumulative collected builder fees per builder (`collected_builder_fees`).
    pub collected_builder_fees: BTreeMap<UserAddress, u64>,
}

/// Errors returned by `BuilderFeeRegistry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuilderFeeError {
    InvalidRate,
    ExceedsProtocolMax,
    NotApproved,
    ExceedsUserApproval,
}

/// Maximum protocol-allowed builder fee rates: 0.1% (10 bps) for perp, 1.0% (100 bps) for spot.
pub const MAX_PERP_BUILDER_FEE_RATE: f64 = 0.001;
pub const MAX_SPOT_BUILDER_FEE_RATE: f64 = 0.01;

impl BuilderFeeRegistry {
    /// Record or update a user's `ApproveBuilderFeeAction` (`max_fee_rate` in `[0.0, 0.01]`).
    pub fn approve(
        &mut self,
        user: UserAddress,
        builder: UserAddress,
        max_fee_rate: f64,
    ) -> Result<(), BuilderFeeError> {
        if !max_fee_rate.is_finite() || max_fee_rate < 0.0 {
            return Err(BuilderFeeError::InvalidRate);
        }
        if max_fee_rate > MAX_SPOT_BUILDER_FEE_RATE {
            return Err(BuilderFeeError::ExceedsProtocolMax);
        }
        if max_fee_rate == 0.0 {
            self.approvals.remove(&(user, builder));
        } else {
            self.approvals.insert((user, builder), max_fee_rate);
        }
        Ok(())
    }

    /// Validate a requested builder fee rate against both protocol market cap and user approval.
    pub fn validate_charge(
        &self,
        user: &UserAddress,
        builder: &UserAddress,
        requested_rate: f64,
        is_spot: bool,
    ) -> Result<f64, BuilderFeeError> {
        if !requested_rate.is_finite() || requested_rate < 0.0 {
            return Err(BuilderFeeError::InvalidRate);
        }
        let protocol_max = if is_spot {
            MAX_SPOT_BUILDER_FEE_RATE
        } else {
            MAX_PERP_BUILDER_FEE_RATE
        };
        if requested_rate > protocol_max {
            return Err(BuilderFeeError::ExceedsProtocolMax);
        }
        let &approved = self
            .approvals
            .get(&(*user, *builder))
            .ok_or(BuilderFeeError::NotApproved)?;
        if requested_rate > approved {
            return Err(BuilderFeeError::ExceedsUserApproval);
        }
        Ok(requested_rate)
    }

    /// Credit collected builder fees (saturating).
    pub fn record_collected(&mut self, builder: UserAddress, amount: u64) {
        let entry = self.collected_builder_fees.entry(builder).or_insert(0);
        *entry = entry.saturating_add(amount);
    }
}
