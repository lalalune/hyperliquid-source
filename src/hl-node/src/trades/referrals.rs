// SPDX-License-Identifier: MIT
//! The user link at fee row +0xc4 and the credits that later fills write.
//! The code index, history and volume words are stored with registration.
use super::Venue;
use crate::ledgers::{put, take};
use action_dispatch::{referral_code, set_referrer};
use action_wire::Address;
use node115_fees::credit::FeeCell;
use node115_fees::spot_fee_breakdown::REFERRAL_DISCOUNT_VOLUME_CUTOFF;
use std::collections::BTreeMap;

/// FeeTracker fields +0x170 and +0x90. Zero width rejects assignment
/// once the owner record has been found. These are local ledger inputs.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ReferralTerms {
    pub bucket_millis: u64,
    pub referrer_keep: f64,
}

#[derive(Default)]
pub(crate) struct ReferralLinks {
    pub terms: ReferralTerms,
    pub users: BTreeMap<Address, set_referrer::User>,
    pub fees: BTreeMap<(Address, u64), FeeCell>,
}

type Payment = ((Address, u64), (u64, u64, (u64, u64)));

impl ReferralLinks {
    /// `collected` has what each builder got in all, over every token, from
    /// the map at +0x138 of the fee state.
    pub fn load(&mut self, collected: &mut BTreeMap<Address, u64>, venue: &mut Venue, mode: u8) {
        let live = &mut venue.live;
        live.mode = mode;
        live.accounts.referral_period_ms = self.terms.bucket_millis;
        live.accounts.fees.referrer_keep = self.terms.referrer_keep;
        live.accounts.referred = std::mem::take(&mut self.users);
        venue.ex.fee_ledger.primary_cells = std::mem::take(&mut self.fees);
        // The total goes back under token 0; `store` sums the tokens again,
        // so a fill in another collateral token keeps the total whole.
        venue.ex.fee_ledger.secondary_credits =
            std::mem::take(collected).into_iter().map(|(user, amount)| ((user, 0), amount)).collect();
    }

    pub fn store(&mut self, collected: &mut BTreeMap<Address, u64>, venue: &mut Venue) {
        self.users = std::mem::take(&mut venue.live.accounts.referred);
        self.fees = std::mem::take(&mut venue.ex.fee_ledger.primary_cells);
        *collected = collected_totals(std::mem::take(&mut venue.ex.fee_ledger.secondary_credits));
        // fee_volume_credit reads the authoritative first word from
        // referrals.volume_rows. Keep only the other words here.
        self.fees.retain(|_, cell| {
            cell.extra_credit = 0;
            *cell != FeeCell::default()
        });
    }

    /// 0x3c17390 reads only the first word of each token row.
    pub fn active_discount(&self, user: &Address, state: &referral_code::State, discount: f64) -> f64 {
        if self.users.get(user).and_then(|row| row.referrer).is_none() {
            return 0.0;
        }
        let amount = state
            .volume_rows
            .get(user)
            .map_or(0, |rows| rows.values().copied().fold(0u64, u64::saturating_add));
        if amount < REFERRAL_DISCOUNT_VOLUME_CUTOFF {
            discount
        } else {
            0.0
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.terms.bucket_millis, self.terms.referrer_keep.to_bits()));
        // Preserve a row whose +0xc4 is still zero after a quota refusal.
        put(
            &mut out,
            self.users.iter().map(|(&k, row)| (k, row.referrer)).collect::<Vec<_>>(),
        );
        let payments = self
            .fees
            .iter()
            .map(|(&key, cell)| (key, (cell.credit, cell.primary_paid, (cell.net_fee, cell.protocol_fee))));
        put(&mut out, payments.collect::<Vec<Payment>>());
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (bucket_millis, keep) = take(input)?;
        let terms = ReferralTerms {
            bucket_millis,
            referrer_keep: f64::from_bits(keep),
        };
        let entries = take::<Vec<(Address, Option<Address>)>>(input)?;
        let users = entries
            .into_iter()
            .map(|(key, referrer)| (key, set_referrer::User { referrer }))
            .collect();
        let mut fees = BTreeMap::new();
        for (key, (credit, primary_paid, (net_fee, protocol_fee))) in take::<Vec<Payment>>(input)? {
            let cell = FeeCell {
                extra_credit: 0,
                credit,
                primary_paid,
                net_fee,
                protocol_fee,
            };
            if cell == FeeCell::default() {
                return Err("empty referral payment row".into());
            }
            fees.insert(key, cell);
        }
        Ok(Self { terms, users, fees })
    }
}

/// What each builder got in all. The secondary map is keyed by
/// `(builder, token)` — a fill credits it under the quote token of its
/// market (`credit_perp_fill`) — so one builder can hold a row per token
/// and the rows must add up, not replace each other.
fn collected_totals(secondary: BTreeMap<(Address, u64), u64>) -> BTreeMap<Address, u64> {
    let mut totals = BTreeMap::new();
    for ((user, _token), amount) in secondary {
        let total = totals.entry(user).or_insert(0);
        *total = total.saturating_add(amount);
    }
    totals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collected_builder_fees_add_up_over_tokens() {
        let builder = [7; 20];
        let other = [8; 20];
        let secondary = BTreeMap::from([((builder, 0), 100), ((builder, 7), 30), ((other, 0), 5)]);
        assert_eq!(
            collected_totals(secondary),
            BTreeMap::from([(builder, 130), (other, 5)])
        );
        assert_eq!(collected_totals(BTreeMap::new()), BTreeMap::new());
        let full = BTreeMap::from([((builder, 0), u64::MAX), ((builder, 1), 1)]);
        assert_eq!(collected_totals(full), BTreeMap::from([(builder, u64::MAX)]));
    }
}
