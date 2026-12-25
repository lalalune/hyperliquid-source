//! Central ClaimRewards sink 0x2bfb830. The amount is credited before its
//! account value is computed. The two operations use different price sources.

use crate::{
    checks::TradingState,
    claim_rewards::{self, Metadata, Row},
    selection::DispatchError,
};
use action_wire::{error_display::ACTION_SUCCESS_TAG, Address};
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Debug)]
pub struct RewardLedger {
    /// +0x7d8. The row writer processes these in native iterator order.
    pub rows: BTreeMap<Address, Vec<Row>>,
    /// Token metadata and the user -> token -> balance map at +0x3f0.
    pub spot: SpotClearinghouse,
    /// +0x648. An empty opt-out set may retain its leaf after removal.
    /// When restoring an empty set, this bit comes from the root pointer.
    pub spot_dusting_empty_root: bool,
    /// +0x610. Credit also inserts the token into this user's set.
    pub credited_tokens: BTreeMap<Address, BTreeSet<usize>>,
    /// +0x318. An absent entry takes the metadata-derived fallback. A
    /// present zero disables entry-notional updates.
    pub entry_prices: BTreeMap<usize, u64>,
    /// Effective return of 0x3bf61d0 per nonzero token. Missing means zero.
    pub valuation_prices: BTreeMap<usize, u64>,
}

mod deposit;
pub(crate) mod scale;

/// 0x434f790 with round_up = false, then 0x2bfbab4..0x2bfbb40.
/// The lookup for token zero is bypassed. The upper bound on the wide
/// quotient is exclusive and is checked before the ordinary-token cap.
pub fn account_value(
    token: usize,
    name: &str,
    amount: u64,
    price: u64,
    decimals: impl FnOnce(usize) -> (u8, u8),
) -> i64 {
    if token == 0 {
        return (amount / 100) as i64;
    }
    let Some(q) = scale::value(amount, token, price, false, decimals) else {
        return 0;
    };
    if token == 1 || name == "HYPE" {
        q as i64
    } else {
        q.min(10_000_000_000_000_000) as i64
    }
}

impl RewardLedger {
    pub fn claim(&mut self, user: Address, state: &mut TradingState) -> Result<(), DispatchError> {
        self.claim_with(user, state, |_, _, _| Ok(()))
    }

    /// 0x2bfb8f0 consumes the writer's pairs in order. Each event follows
    /// its own balance and account-value updates, even at a zero mark.
    pub fn claim_with(
        &mut self,
        user: Address,
        state: &mut TradingState,
        mut emit: impl FnMut((u64, u64), &[Metadata], &SpotClearinghouse) -> Result<(), claim_rewards::Fault>,
    ) -> Result<(), DispatchError> {
        let metadata: Vec<_> = self
            .spot
            .tokens
            .iter()
            .map(|spec| Metadata {
                decimals: spec.sz_decimals,
                width: spec.wei_decimals,
            })
            .collect();
        let out = claim_rewards::claim(&mut self.rows, &user, &metadata)
            .map_err(DispatchError::RewardState)?;
        if out.status != ACTION_SUCCESS_TAG {
            return Err(DispatchError::Rejected(out.status));
        }

        // The writer validated both exponents for every returned row. Its
        // entire pass precedes the consumption loop at 0x2bfb8f0.
        for (key, amount) in out.claims {
            let token = key as usize;
            let spec = &self.spot.tokens[token];
            let decimals = |i: usize| (metadata[i].decimals, metadata[i].width);
            let entry_price = if token == 0 {
                0
            } else {
                self.entry_prices.get(&token).copied().unwrap_or_else(|| {
                    // 0x3c49360 reads the width of token zero here.
                    10u64.pow(u32::from(metadata[0].width - spec.sz_decimals))
                })
            };
            let balance = self
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token)
                .or_default();
            self.credited_tokens.entry(user).or_default().insert(token);
            balance
                .apply_delta(token, false, amount, entry_price != 0, |wei| {
                    scale::entry(wei, token, entry_price, decimals)
                })
                .expect("0x3bfa910 credit saturates and has no debit failure");

            let price = self
                .valuation_prices
                .get(&token)
                .copied()
                .unwrap_or_default();
            let value = account_value(token, &spec.name, amount, price, decimals);
            // 0x2a8a8e0 called with Some(0). The second accumulator adds
            // zero. The insert at 0x26f6d6a gives a new user class byte 2.
            state.users.entry(user).or_insert(None);
            let counter = state.user_value.entry(user).or_default();
            *counter = counter.saturating_add(value / 10_000);
            emit((key, amount), &metadata, &self.spot).map_err(DispatchError::RewardState)?;
        }
        Ok(())
    }
}
