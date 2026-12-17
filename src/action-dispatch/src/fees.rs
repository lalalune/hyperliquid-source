//! RE-010. Fee trial arm 55 shares its active rows with sub-account
//! creation. The four lanes are perp cross, perp add, spot cross, spot add.

use crate::{
    accounts::decimal_f64,
    selection::{ActionView, Admission, DispatchError, HandlerContext, HandlerResult},
};
use action_wire::Address;
use node115_daycount_date::node115_date_from_ce_days;
use std::{collections::BTreeMap, num::NonZeroU32};

#[derive(Default, Debug)]
pub struct Parameters {
    /// Fee tracker +0x188. Its numeric value participates in the error code.
    pub disabled: u8,
    /// First four doubles of the 48-byte rows at +8.
    pub templates: Vec<[f64; 4]>,
    /// +0x20. Only the second lane is compared on this path.
    pub alternatives: Vec<[f64; 2]>,
    /// +0x38, in native order.
    pub discounts: Vec<[f64; 2]>,
    /// Per-user +0xc0, represented in CE days as in set_referrer::Moment.
    pub last_trial: BTreeMap<Address, i32>,
    /// +0x88 and +0x90. Each uses a separate volume cutoff.
    pub referral_discount: f64,
    pub referrer_keep: f64,
}

fn plus_days(days: i32, increment: i32) -> Result<NonZeroU32, DispatchError> {
    days.checked_add(increment)
        .and_then(|day| NonZeroU32::new(node115_date_from_ce_days(day)))
        .ok_or(DispatchError::TrialDateOverflow)
}

impl Parameters {
    fn matches(&self, values: [f64; 4]) -> bool {
        let mut pair = false;
        for template in &self.templates {
            if template[0] == values[0] && template[2] == values[2] {
                pair = true;
                if template[1] == values[1] && template[3] == values[3] {
                    return true;
                }
            }
        }
        pair && self
            .alternatives
            .iter()
            .any(|row| row[1] == values[1] && row[1] == values[3])
    }

    fn discount(&self, level: f64) -> f64 {
        let mut discount = 0.;
        for &[threshold, value] in &self.discounts {
            if threshold > level {
                break;
            }
            discount = value;
        }
        discount
    }
}

impl Admission<'_> {
    pub(crate) fn start_fee_trial<R>(
        &mut self,
        action: &ActionView<'_>,
        user: Address,
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use DispatchError::{MissingTime, Rejected};
        // 0x2385543 uses the original key even when admission found an override.
        if context.mode_b9a == 3 {
            return Err(Rejected(0x91));
        }
        if self.registered_owner(&user)?.is_some() {
            return Err(Rejected(0xea));
        }
        let parameters = &self.accounts.fees;
        let tracker = &mut self.accounts.sub_accounts;
        let mut row = tracker.effective_settings(&user);
        if parameters.disabled != 0 || row.extra.is_some() {
            return Err(Rejected(0x149 + 4 * u16::from(parameters.disabled)));
        }

        // 0x36a5540 validates one length and decimal at a time.
        let mut requested = [0.; 4];
        for (dest, offset) in requested.iter_mut().zip([0x20, 8, 0x50, 0x38]) {
            *dest = decimal_f64(action.text(offset)?)?;
        }
        if !parameters.matches(requested) {
            return Err(Rejected(0x14a));
        }

        let today = context.now.ok_or(MissingTime)?.parts().0;
        if let Some(&last) = parameters.last_trial.get(&user) {
            let limit = plus_days(last, 90)?;
            if limit.get() as i32 > node115_date_from_ce_days(today) as i32 {
                return Err(Rejected(0x14c));
            }
        }
        let end = plus_days(today, 14)?;
        let factor = 1. - parameters.discount(row.rates[4]);
        let adjusted = requested.map(|r| if r > 0. { r * factor } else { r });
        if !(0..4).any(|i| row.rates[i] - adjusted[i] > 0.) {
            return Err(Rejected(0x14b));
        }

        // Stack +0x40/+0x30/+0x20 hold the unadjusted request, then
        // +0x60/+0x50 the old rates. 0x3c187fd selects the right lane on
        // a tie and restores the old rate on an unordered right lane.
        let mut extra = [0.; 8];
        extra[..4].copy_from_slice(&requested);
        extra[4..].copy_from_slice(&row.rates[..4]);
        row.extra = Some((end, extra));
        for (original, next) in row.rates.iter_mut().zip(adjusted) {
            if !(next.is_nan() || *original < next) {
                *original = next;
            }
        }
        // 0x3c18865 walks +0x18 in each 64-byte child. 0x3c189bd
        // performs the final caller lookup. Child settings are replaced.
        if let Some(children) = tracker.children.get(&user) {
            for child in children {
                tracker.settings.insert(child.address, row);
            }
        }
        tracker.settings.insert(user, row);
        Ok(HandlerResult::Success)
    }
}

// 0x4485ced writes a separate byte for the factor. The absence
// marker takes the same path as an ordinary DEX.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Scale {
    pub multiplier: f64,
    pub reduced: bool,
}

impl Scale {
    // 0x3c15d38 and 0x3c161a8 divide rebates between two legs.
    // Applying the referral discount to each leg before summing is
    // significant at the integer truncation boundary.
    fn rates(self, rate: f64, discount: f64) -> (f64, f64) {
        let mut first = self.multiplier;
        let second = if rate < 0. {
            first = (first / (1. + first)).min(0.5);
            1. - first
        } else {
            first.max(1.)
        };
        let factor = if self.reduced { 0.1 } else { 1. };
        let mut a = first * rate * factor;
        let mut b = second * rate * factor;
        if !(a < 0. || b < 0.) {
            a *= 1. - discount;
            b *= 1. - discount;
        }
        (a, a + b)
    }
}

/// Read-only view of the fee tracker at exchange +0x7d8, paired with
/// the same user records used for sub-accounts and referral assignment.
pub(crate) struct Quotes<'a> {
    pub mode: u8,
    pub accounts: &'a crate::sub_accounts::SubAccounts,
    pub parameters: &'a Parameters,
    pub referred: &'a BTreeMap<Address, crate::set_referrer::User>,
    pub volumes: &'a BTreeMap<Address, BTreeMap<u64, u64>>,
}

impl Quotes<'_> {
    // 0x3c15810. The network mode is passed verbatim at 0x3c1634b.
    fn reward(
        &self,
        referrer: Address,
        volume: u64,
        settings: &crate::sub_accounts::AccountSettings,
    ) -> f64 {
        if volume >> 11 > 0x2e90edc {
            return 0.;
        }
        if self.mode != 0 {
            return self.parameters.referrer_keep;
        }
        let level = self.accounts.effective_settings(&referrer).rates[4];
        let discount = self.parameters.discount(level);
        if discount > 0. {
            let own = self.parameters.discount(settings.rates[4]);
            ((discount - own) * settings.factor).max(0.)
        } else {
            0.
        }
    }

    /// 0x3c15ba0 with the absent +0xb8 builder set by 0x447beb0 and
    /// 0x447bef8. The caller has already bounded the notional to < i64::MAX.
    pub fn quote(
        &self,
        user: Address,
        notional: u64,
        cross: bool,
        scale: Scale,
    ) -> crate::vault::netting::Fees {
        use vaults::finite_clamp_i64;
        let row = self.accounts.effective_settings(&user);
        let referrer = self.referred.get(&user).and_then(|r| r.referrer);
        let volume = self
            .volumes
            .get(&user)
            .map_or(0, |v| v.values().copied().fold(0u64, u64::saturating_add));
        let discount = if referrer.is_some() && volume >> 8 <= 0x9502f8 {
            self.parameters.referral_discount
        } else {
            0.
        };
        let lane = usize::from(!cross);
        let (first, rate) = scale.rates(row.rates[lane], discount);
        let value = notional as f64;
        let fee = finite_clamp_i64(rate * value);
        // 0x3c15e9a computes a difference of rates before multiplying.
        let trial = row.extra.map_or(0, |(_, data)| {
            let (_, original) = scale.rates(data[4 + lane], discount);
            finite_clamp_i64((original - rate).max(0.) * value).max(0) as u64
        });
        let referral = if fee > 0 {
            referrer.map(|address| {
                let fraction = self.reward(address, volume, &row);
                let amount = finite_clamp_i64(fraction * fee as f64).max(0);
                (address, amount as u64)
            })
        } else {
            None
        };
        let remaining = fee - referral.map_or(0, |(_, amount)| amount as i64);
        let fraction = if rate == 0. { 0. } else { first / rate };
        let share = finite_clamp_i64(remaining as f64 * fraction);
        crate::vault::netting::Fees {
            debit: fee.max(0) as u64 + trial,
            rebate: fee.min(0).unsigned_abs(),
            trial,
            referral,
            distribution: [share, remaining.saturating_sub(share)],
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn trial_special_keys_skip_active_settings_but_still_check_cooldown() {
        use super::*;
        use crate::{
            aliases::{AliasTable, Overrides},
            set_referrer::Moment,
            sub_accounts::AccountSettings,
        };
        use vaults::sub_account::ExistingSubAccount;

        let child = [3; 20];
        let today = 719_163;
        let ctx = HandlerContext {
            now: Moment::new(today, 0, 0),
            ..Default::default()
        };
        let active = AccountSettings {
            rates: [1.; 5],
            extra: Some((plus_days(today, -1).unwrap(), [2.; 8])),
            factor: 1.,
        };
        let mut bytes = [0; 104];
        bytes[0] = 0xbd;
        let strings = [8, 0x20, 0x38, 0x50].map(|offset| {
            bytes[offset + 16] = 1;
            (offset, &b"0"[..])
        });
        let action = ActionView {
            strings: &strings,
            ..ActionView::inline(&bytes)
        };

        for byte in [0xff, 0xfe] {
            let special = [byte; 20];
            let mut ordinary = special;
            ordinary[19] ^= 1;
            // +0x70 tests presence even for yesterday. The two exact keys
            // bypass that read, but rejoin before +0xc0 at 0x3c186b1.
            for (user, elapsed, has_trial, expected) in [
                (ordinary, 89, true, Some(0x149)),
                (special, 89, true, Some(0x14c)),
                (special, 90, true, Some(0x14b)),
                (ordinary, 90, false, None),
            ] {
                let mut gate = Admission {
                    overrides: Overrides::Tree(&BTreeMap::new()),
                    aliases: AliasTable {
                        rows: &[],
                        controls: &[],
                        buckets: &[],
                        seeds: [0; 2],
                    },
                    restricted: &Default::default(),
                    selector: &Default::default(),
                    state: &mut Default::default(),
                    accounts: &mut Default::default(),
                };
                let tracker = &mut gate.accounts.sub_accounts;
                tracker.children.insert(
                    user,
                    vec![ExistingSubAccount {
                        address: child,
                        label: String::new(),
                    }],
                );
                let mut caller = active;
                if !has_trial {
                    caller.extra = None;
                }
                tracker.settings.insert(user, caller);
                tracker.settings.insert(child, active);
                let before = tracker.settings.clone();
                gate.accounts.fees.templates.push([0.; 4]);
                gate.accounts.fees.last_trial.insert(user, today - elapsed);

                let result = gate.start_fee_trial::<()>(&action, user, &ctx);
                let settings = &gate.accounts.sub_accounts.settings;
                if let Some(code) = expected {
                    assert_eq!(result, Err(DispatchError::Rejected(code)));
                    assert_eq!(*settings, before);
                } else {
                    assert_eq!(result, Ok(HandlerResult::Success));
                    assert_eq!(settings[&child], settings[&user]);
                    assert_eq!(settings[&child].rates, [0., 0., 0., 0., 1.]);
                }
                assert_eq!(gate.accounts.fees.last_trial[&user], today - elapsed);
            }
        }
    }

    #[test]
    fn decimal_conversion_matches_the_fee_trial_corpus() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../node115-fee-trial/tests/decimals.tsv"
        );
        let vectors = std::fs::read_to_string(path).unwrap();
        let mut count = 0;
        for line in vectors.lines() {
            let (text, bits) = line.split_once('\t').unwrap();
            let value = super::decimal_f64(text).unwrap();
            assert_eq!(
                value.to_bits(),
                u64::from_str_radix(bits, 16).unwrap(),
                "{text}"
            );
            count += 1;
        }
        assert_eq!(count, 16_000);
    }
}

#[cfg(test)]
mod quote_tests;
