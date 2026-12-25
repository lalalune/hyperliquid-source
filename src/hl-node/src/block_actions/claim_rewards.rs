// SPDX-License-Identifier: MIT
//! Node #115 claimRewards, index 5. See RE-010-i3924-claim-rewards-block.
use super::{ActionResult, Address, DispatchError, State, in_pair, node115_date_from_ce_days};
use crate::ledgers::{put, take};
use action_dispatch::checks::TradingState;
pub use action_dispatch::claim_rewards::ClaimEvent;
use action_dispatch::claim_rewards::{EventState, LabelContext, Row, TokenLabel};
use action_dispatch::rewards::RewardLedger;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use std::collections::BTreeMap;
use std::mem;

/// The price used for spot cost basis and the mark for user value are
/// independent. A missing entry uses token zero's width. A missing mark is zero.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct RewardPrices {
    pub entry: BTreeMap<usize, u64>,
    pub valuation: BTreeMap<usize, u64>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Claims {
    /// Fee-cell word +0x10. Keys also identify tokens credited by claims.
    pub claimed: BTreeMap<(Address, u64), u64>,
    /// Signed account word +0x10. The second increment is always zero.
    pub values: BTreeMap<Address, i64>,
    pub prices: RewardPrices,
}

impl Claims {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.claimed.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
        put(&mut out, self.values.iter().map(|(&k, &v)| (k, v)).collect::<Vec<_>>());
        for prices in [&self.prices.entry, &self.prices.valuation] {
            put(
                &mut out,
                prices.iter().map(|(&k, &v)| (k as u64, v)).collect::<Vec<_>>(),
            );
        }
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let claimed = take::<Vec<((Address, u64), u64)>>(input)?;
        if claimed.iter().any(|&(_, value)| value == 0) {
            return Err("zero cumulative reward".into());
        }
        let values = take::<Vec<(Address, i64)>>(input)?;
        let mut prices = RewardPrices::default();
        for rows in [&mut prices.entry, &mut prices.valuation] {
            for (token, price) in take::<Vec<(u64, u64)>>(input)? {
                rows.insert(token as usize, price);
            }
        }
        Ok(Self {
            claimed: claimed.into_iter().collect(),
            values: values.into_iter().collect(),
            prices,
        })
    }
}

// The local spot ledger has ordinary tokens, with no outcome-token book.
// Use the same labels as the fallback arm at 0x421b365.
fn labels(spot: &SpotClearinghouse) -> LabelContext<()> {
    let tokens = spot
        .tokens
        .iter()
        .map(|token| TokenLabel {
            before_name: [0; 6],
            name: token.name.clone(),
            after_name: [0; 34],
        })
        .collect();
    LabelContext {
        before_tokens: [0; 3],
        tokens,
        after_tokens: [0; 3],
        book: (),
    }
}

pub(super) fn apply(state: &mut State<'_>, user: Address) -> Result<ActionResult, String> {
    let claims = &mut *state.claims;
    let cells = &mut state.venue.ex.fee_ledger.primary_cells;
    // +8 of the 48-byte fee cell is the pending amount. Use the live
    // exchange so a payment made earlier in this block can be consumed.
    let mut ledger = RewardLedger::default();
    let rows = cells
        .range((user, 0)..=(user, u64::MAX))
        .filter_map(|(&(_, key), cell)| {
            (cell.credit != 0).then(|| Row {
                key,
                pending: cell.credit,
                claimed: claims.claimed.get(&(user, key)).copied().unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();
    let in_pair = in_pair(state.deployment.as_ref(), state.books);
    let unpriced = rows.iter().map(|row| row.key as usize).any(|token| {
        token != 0 && !claims.prices.valuation.contains_key(&token) && in_pair(token)
    });
    if !rows.is_empty() {
        ledger.rows.insert(user, rows);
    }
    ledger.spot = mem::take(state.staking.spot);
    ledger.entry_prices = mem::take(&mut claims.prices.entry);
    ledger.valuation_prices = mem::take(&mut claims.prices.valuation);
    let mut trading = TradingState::default();
    trading.user_value = mem::take(&mut claims.values);

    // Local blocks have no transaction ID context. The tag != 1 path
    // supplies zero context bytes and the exchange clock at +0x60.
    let now = state.staking.now;
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&node115_date_from_ce_days(now.major).to_le_bytes());
    bytes[4..8].copy_from_slice(&now.seconds.to_le_bytes());
    bytes[8..].copy_from_slice(&now.nanos.to_le_bytes());
    let event = EventState {
        tag: 0,
        word_08: 0,
        word_28: 0,
        bytes_60: bytes,
        mode_170a: 0,
    };
    let mut context = None;
    let result = ledger.claim_with(user, &mut trading, |pair, metadata, spot| {
        let names = context.get_or_insert_with(|| labels(spot));
        let record = event.record(
            user,
            pair,
            metadata,
            names,
            |_, _, _, _| unreachable!(),
            |_, _| Ok::<_, ()>(None),
        )?;
        state.events.push(record);
        Ok(())
    });
    *state.staking.spot = ledger.spot;
    claims.prices.entry = ledger.entry_prices;
    claims.prices.valuation = ledger.valuation_prices;
    claims.values = trading.user_value;
    match result {
        Err(DispatchError::Rejected(tag)) => Ok(ActionResult::Rejected(tag)),
        Err(error) => Err(format!("claimRewards: {error:?}")),
        Ok(()) => {
            if unpriced {
                state.coverage.unpriced.insert(user);
            }
            for row in ledger.rows.remove(&user).unwrap_or_default() {
                if row.pending == 0 {
                    let key = (user, row.key);
                    cells.get_mut(&key).expect("row came from this fee cell").credit = 0;
                    claims.claimed.insert(key, row.claimed);
                }
            }
            Ok(ActionResult::Applied)
        }
    }
}
