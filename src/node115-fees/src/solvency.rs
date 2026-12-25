//! Protocol net-fee solvency floor (`0x36a58d0`), fee-rate dust/cap bounds (`0x36a1c20`),
//! and volume-gated action thresholds (`0x2c2cb40`, `0x2c59480`) grounded in node #115.
//!
//! Binary evidence (`RE-004-node115-fee-solvency-and-vlm-gates`):
//! - `0x36a1c20..0x36a31ff` (5,599 B, `l1/src/fees/fees.rs`): validates `FeeSchedule`:
//!   - taker (`cross`/`spot_cross`) rates: `r == 0.0 || (0.0001 <= r <= 0.001)` (`0x459b50`, `0x459af0`),
//!   - maker (`add`/`spot_add`/MM) rates (via `0x36e1b90`): `|r| <= 0.001` and if `r > 0.0` then `r >= 0.0001`,
//!   - discounts/proportions in `[0.0, 1.0]` (`0x4592b0`), staking tier bounds `(<= 5.0, <= 0.5)` (`0x4593d0`, `0x459490`),
//!   - invokes `0x36a58d0` twice (`0x36a2e1c` & `0x36a2eba`, perp & spot) for net-fee solvency.
//! - `0x36a58d0..0x36a5d40` (1,136 B): computes:
//!   - `min_add = f64::min(vip_adds.last().unwrap_or(base_add), mm_adds.last().unwrap_or(base_add))`
//!   - `min_cross = vip_crosses.last().unwrap_or(base_cross)`
//!   - `after_referral = min_cross * (1.0 - referral_discount)`
//!   - `net_cross_referral = after_referral * (1.0 - max_staking_discount) * (1.0 - referrer_keep)`
//!   - `net_cross_trial = after_referral * (1.0 - trial_discount)`
//!   - checks `net_cross.mul_add(scale, min_add * scale) >= 5e-6` (`0x459388`) for BOTH paths
//!     across all 6 protocol fee scale multipliers `[1.0, 0.2, 6.0, 0.1, 2.0, 40.0]` at `.rodata 0x79d4d0`.
//! - `0x2c2cb40..0x2c2cf4a` (1,034 B): `ScheduleCancel` volume gate `scaled_vlm >= 100_000_000`
//!   (`0x5f5e100`, `$1,000,000` at `/ 100.0`), max `5` days ahead, max `10` per UTC day (`cmp [rax], 9`).
//! - `0x2c59480..0x2c5995b` (1,243 B): combined user + subaccounts scaled volume gate
//!   `<= 2_000_000_000` (`0x77359400`) via saturating `0x2a8ae60` fold (`qtys/impl_ntl.rs:682`).

use node115_assets::qtys::OverflowSink;

use crate::vlm::ScaledVlm;

/// Six protocol fee scale multipliers located at node #115 `.rodata` `0x79d4d0..0x79d500`.
pub const PROTOCOL_FEE_SCALES: [f64; 6] = [1.0, 0.2, 6.0, 0.1, 2.0, 40.0];

/// Minimum net protocol fee floor (`0.0005%` = `0.05 bps`) at node #115 `.rodata` `0x459388`.
pub const MIN_NET_PROTOCOL_FEE: f64 = 5e-6;

/// Minimum non-zero positive fee rate (`0.01%` = `1 bps`) at node #115 `.rodata` `0x459b50`.
pub const MIN_POSITIVE_FEE_RATE: f64 = 0.0001;

/// Maximum absolute fee rate (`0.1%` = `10 bps`) at node #115 `.rodata` `0x459af0`.
pub const MAX_FEE_RATE: f64 = 0.001;

/// `ScheduleCancel` minimum scaled volume (`0x5f5e100` = `100_000_000`, `$1M` at `/ 100.0`, `0x2c2cb7e`).
pub const SCHEDULE_CANCEL_MIN_SCALED_VLM: u64 = 100_000_000;

/// `ScheduleCancel` maximum lookahead in days (`mov edx, 5` at `0x2c2cc6d`).
pub const SCHEDULE_CANCEL_MAX_DAYS_AHEAD: u64 = 5;

/// `ScheduleCancel` maximum scheduled cancels per UTC day (`cmp [rax], 9` at `0x2c2ce90` -> 10 max).
pub const SCHEDULE_CANCEL_MAX_PER_DAY: u64 = 10;

/// Combined user + subaccounts scaled volume ceiling (`0x77359400` = `2_000_000_000`, `0x2c5965d`).
pub const COMBINED_SUBACCOUNT_MAX_SCALED_VLM: u64 = 2_000_000_000;

/// Exact `#115` `0x36a2ef3..0x36a2f56` taker rate validity predicate:
/// `0.0 <= rate <= 0.001`, and if `rate > 0.0` then `rate >= 0.0001`.
#[inline]
pub fn is_valid_taker_rate(rate: f64) -> bool {
    if !(0.0..=MAX_FEE_RATE).contains(&rate) {
        return false;
    }
    rate == 0.0 || rate >= MIN_POSITIVE_FEE_RATE
}

/// Exact `#115` `0x36a3026..0x36a3059` maker rate validity predicate:
/// `rate.abs() <= 0.001`, and if `rate > 0.0` then `rate >= 0.0001` (negative rebates allowed).
#[inline]
pub fn is_valid_maker_rate(rate: f64) -> bool {
    if !rate.is_finite() || rate.abs() > MAX_FEE_RATE {
        return false;
    }
    rate <= 0.0 || rate >= MIN_POSITIVE_FEE_RATE
}

/// Inputs to node #115 `0x36a58d0` (`FeeSchedule` protocol net-fee solvency check).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SolvencyCheckInputs<'a> {
    pub vip_adds: &'a [f64],
    pub mm_adds: &'a [f64],
    pub vip_crosses: &'a [f64],
    pub base_add: f64,
    pub base_cross: f64,
    pub max_staking_discount: f64,
    pub referral_discount: f64,
    pub trial_discount: f64,
    pub referrer_keep: f64,
}

/// Finite-input first pass of the `#115` `0x36a58d0` net-fee solvency check across all 6 `PROTOCOL_FEE_SCALES`:
/// verifies that both the referral path (`(1 - referral) * (1 - stake) * (1 - keep)`) and the
/// trial path (`(1 - referral) * (1 - trial)`) keep `net_cross * scale + min_add * scale >= 5e-6`
/// for every `scale` in `[1.0, 0.2, 6.0, 0.1, 2.0, 40.0]`.
pub fn check_net_fee_solvency_0x36a58d0(inputs: SolvencyCheckInputs<'_>) -> bool {
    check_with_traversal(inputs, |_| 2)
}

/// Numerical captures used by the point kernel. The original record pointer
/// at capture +0x18 is used for diagnostics and is omitted here.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SolvencyTraversal {
    pub last_cross: f64,
    pub discount: f64,
    pub keep: f64,
    pub min_add: f64,
    pub first_cross: f64,
}

#[allow(clippy::neg_cmp_op_on_partial_ord)]
pub(crate) fn check_with_traversal(
    inputs: SolvencyCheckInputs<'_>,
    traverse: impl FnOnce(SolvencyTraversal) -> u64,
) -> bool {
    let last_vip_add = inputs.vip_adds.last().copied().unwrap_or(inputs.base_add);
    let last_mm_add = inputs.mm_adds.last().copied().unwrap_or(inputs.base_add);
    let min_add = last_vip_add.min(last_mm_add);
    let min_cross = inputs
        .vip_crosses
        .last()
        .copied()
        .unwrap_or(inputs.base_cross);

    // 0x36a59aa rounds the +0x28 product before +0x30 is applied.
    // 0x36a5afb reuses that first product for the +0x38 branch.
    let after_referral = min_cross * (1.0 - inputs.referral_discount);
    let net_cross_referral =
        after_referral * (1.0 - inputs.max_staking_discount) * (1.0 - inputs.referrer_keep);
    let net_cross_trial = after_referral * (1.0 - inputs.trial_discount);

    for &scale in &PROTOCOL_FEE_SCALES {
        let ref_net = if scale == 1.0 {
            net_cross_referral + min_add
        } else {
            net_cross_referral.mul_add(scale, min_add * scale)
        };
        if !(ref_net >= MIN_NET_PROTOCOL_FEE) {
            return false;
        }
        let trial_net = if scale == 1.0 {
            net_cross_trial + min_add
        } else {
            net_cross_trial.mul_add(scale, min_add * scale)
        };
        if !(trial_net >= MIN_NET_PROTOCOL_FEE) {
            return false;
        }
    }
    // 0x36a5cb2..0x36a5cc5 tests the whole returned tag before cleanup.
    traverse(SolvencyTraversal {
        last_cross: min_cross,
        discount: inputs.referral_discount,
        keep: inputs.trial_discount,
        min_add,
        first_cross: inputs.vip_crosses.first().copied().unwrap_or(inputs.base_cross),
    }) == 2
}

/// Volume gate check matching `#115` `0x2c2cb7e..0x2c2cba0` (`ScheduleCancel`):
/// returns `Ok(())` when `scaled_vlm >= 100_000_000`, else `Err(scaled_vlm as f64 / 100.0)`.
#[inline]
pub fn check_schedule_cancel_volume_gate(scaled_vlm: ScaledVlm) -> Result<(), f64> {
    if scaled_vlm.0 >= SCHEDULE_CANCEL_MIN_SCALED_VLM {
        Ok(())
    } else {
        Err((scaled_vlm.0 as f64) / 100.0)
    }
}

/// Combined user + subaccounts scaled volume gate matching `#115` `0x2c595cb..0x2c59672`
/// (saturating fold with `qtys/impl_ntl.rs:682` overflow sink against `2_000_000_000`).
/// Ok means continue at 0x2c59680. Err carries the word written at 0x2c59674.
pub fn check_combined_subaccount_volume_gate(
    master_vlm: ScaledVlm,
    subaccount_vlms: &[ScaledVlm],
    sink: &mut impl OverflowSink,
) -> Result<(), u16> {
    let mut total = master_vlm;
    for &sub in subaccount_vlms {
        total = total.sat_add(sub, sink);
    }
    if total.0 <= COMBINED_SUBACCOUNT_MAX_SCALED_VLM {
        Ok(())
    } else {
        Err(0x119)
    }
}

/// Word at +0 and the two f64s at +8/+16 on the 0x560f4fa rejection path.
#[derive(Debug, PartialEq)]
pub struct VolumeGateRejection {
    pub code: u16,
    pub volume_threshold: f64,
    pub signed_threshold: f64,
}

/// #115 0x560f166, tag 4, on the nonnegative return path at 0x560f241.
/// The two signed inputs are already resolved (stack +0x130 and R14).
/// Ok means continue at 0x560f513. The action can still fail later.
pub fn check_tag_four_volume_gate<'a>(
    leading: crate::UserAddress,
    middle: &[[u8; 64]],
    resolve: impl FnMut(crate::UserAddress) -> (&'a [crate::UserVolumeTotals], crate::UserVolumeTotals),
    amounts: (i64, i64),
    floors: (ScaledVlm, i64),
    sink: &mut impl OverflowSink,
) -> Result<(), VolumeGateRejection> {
    use crate::vlm::{VolumeSegments, fold_volume_segments};
    let segments = VolumeSegments {
        leading_tag: 1,
        leading,
        range_tag: 1,
        first: &[],
        middle,
        last: &[],
    };
    let volume = fold_volume_segments(ScaledVlm::ZERO, &segments, resolve, sink);
    tag_four_decision(volume, amounts, floors, sink)
}

/// Resolved #115 tables relative to R12 at 0x560f185 and 0x560f1f5.
pub struct TagFourTables<'a> {
    pub batches: crate::vlm::VolumeMap<'a, 56>,
    pub perps: &'a [crate::vlm::VolumeMap<'a, 152>],
    pub spot: crate::vlm::VolumeMap<'a, 112>,
}

impl TagFourTables<'_> {
    /// Same nonnegative base and continuation contract as check_tag_four_volume_gate.
    /// Storage maps a selected nonempty batch pointer to its backing records.
    pub fn check<'a>(
        &self,
        leading: &crate::UserAddress,
        storage: impl FnOnce(u64) -> &'a [[u8; 64]],
        amounts: (i64, i64),
        floors: (ScaledVlm, i64),
        sink: &mut impl OverflowSink,
    ) -> Result<(), VolumeGateRejection> {
        let volume = self.batches.tag_four_volume(leading, storage, self.perps, &self.spot, sink);
        tag_four_decision(volume, amounts, floors, sink)
    }
}

fn tag_four_decision(
    volume: ScaledVlm,
    (base, adjustment): (i64, i64),
    (volume_floor, signed_floor): (ScaledVlm, i64),
    sink: &mut impl OverflowSink,
) -> Result<(), VolumeGateRejection> {
    let total = signed_sum(base, adjustment, sink);
    if volume >= volume_floor || total >= signed_floor {
        return Ok(());
    }
    Err(VolumeGateRejection {
        code: 0x187,
        volume_threshold: volume_floor.0 as f64 / 100.0,
        signed_threshold: signed_floor as f64 / 1_000_000.0,
    })
}

fn signed_sum(base: i64, adjustment: i64, sink: &mut impl OverflowSink) -> i64 {
    base.checked_add(adjustment).unwrap_or_else(|| {
        sink.report(node115_assets::qtys::OverflowKind::SignedAdd);
        base.saturating_add(adjustment)
    })
}

/// Distinguish the two exceptional branches from the ordinary 0x187 result.
#[derive(Debug, PartialEq)]
pub enum TagFourFailure {
    BaseOutOfRange,
    MinimumAdjustment,
    Rejected(VolumeGateRejection),
}

/// #115 0x560f259..0x560f491. Each pair supplies the first signed output of
/// the call through 0x64e6d20 and the f64 at DEX +0x4e0, in storage order.
pub fn dex_adjustment(
    values: impl IntoIterator<Item = (i64, f64)>,
    sink: &mut impl OverflowSink,
) -> Result<i64, TagFourFailure> {
    use crate::credit::FILL_FEE_PRE_X100_CAP as LIMIT;
    let mut total = 0;
    for (amount, scale) in values {
        let product = amount as f64 * scale;
        // Finite conversions truncate and saturate. The absolute-value
        // guard at 0x560f373 precedes the narrower magnitude bound.
        let value = if product.is_finite() { product as i64 } else { 0 };
        if value == i64::MIN {
            return Err(TagFourFailure::MinimumAdjustment);
        }
        total = signed_sum(total, value.clamp(-LIMIT, LIMIT), sink);
    }
    Ok(total)
}

impl TagFourTables<'_> {
    /// Resolve the leading user's spot base after the volume fold, then
    /// consume the DEX results lazily, even if volume alone would suffice.
    pub fn check_with_dex<'a, S: OverflowSink>(
        &self,
        leading: &crate::UserAddress,
        storage: impl FnOnce(u64) -> &'a [[u8; 64]],
        spot_base: impl FnOnce(&crate::UserAddress, &mut S) -> u64,
        dexes: impl IntoIterator<Item = (i64, f64)>,
        floors: (ScaledVlm, i64),
        sink: &mut S,
    ) -> Result<(), TagFourFailure> {
        let volume = self.batches.tag_four_volume(leading, storage, self.perps, &self.spot, sink);
        let base = i64::try_from(spot_base(leading, sink))
            .map_err(|_| TagFourFailure::BaseOutOfRange)?;
        let delta = dex_adjustment(dexes, sink)?;
        tag_four_decision(volume, (base, delta), floors, sink).map_err(TagFourFailure::Rejected)
    }
}
