//! Node #115 spot order preparation, 0x2894fa0 and 0x2d40ae0.
//! See RE-010-node115-exchange-spot-orders and RE-010-node115-exchange-outcome-orders
//! for the three layouts.
use crate::{
    builder_fees::OrderAccounts,
    orchestrator::Exchange,
    outcome_orders::{OUTCOME_TICK, OUTCOME_UNIT},
    trading::{market_bound, OrderContext, OrderError, PreparedOrder, PreparedType},
};
use action_dispatch::{accounts::AccountState, checks::Market, order_batch::Batch};
use action_wire::user::orders::Grouping;
use node115_assets::{Side, SpotAsset, Token};
use node115_orderbook::{
    mid_market_order_builder::tick_size_with_cap,
    order_band_gates::{band_outcome, GateOutcome},
    order_group_admission::PreparedRow,
    Book, BookKind,
};
use std::collections::{BTreeMap, BTreeSet};
use vaults::deposit::PROTECTED_VAULT_SET_A;

#[derive(Clone, Debug, Default)]
pub struct SpotOrderState {
    pub volumes: crate::spot_credit::SpotVolumes,
    /// Exchange +0xa72. The shortfall check precedes account preparation.
    pub cancel_on_shortfall: bool,
    /// Token +0x58/+0x60, in native order. Only read on the indexed path.
    pub token_pairs: BTreeMap<Token, Vec<SpotAsset>>,
    /// +8 and +0x30 of the same user row returned from the +0x968 index.
    pub request_counts: BTreeMap<crate::Address, u64>,
    pub request_times: BTreeMap<crate::Address, crate::clock::ExchangeTime>,
    /// Exchange +0x378, indexed by quote. A missing entry halts trading.
    pub quote_halted: BTreeMap<Token, bool>,
    /// Keys in the placement table at +0x3fc8. Only the keys are read here.
    pub placement_pairs: BTreeSet<SpotAsset>,
    /// Fixed set at +0x290. A hit overrides indexed outcomes in 0x3c07600.
    pub classified: BTreeSet<Token>,
    /// +0xd8, reverse index for the outcome rows in AccountState.
    pub token_outcomes: BTreeMap<Token, u64>,
    /// Exchange +0x248. Required only by class two at 0x3c11e42.
    pub outcome_fee_multiplier: Option<f64>,
    /// Outcome row +0x70, keyed by the outcome ID at +0x98.
    pub outcome_fee_shares: BTreeMap<u64, f64>,
    /// Token +0x143 recipient and +0x118 share in units of 1/100,000.
    pub deployer_shares: BTreeMap<Token, (crate::Address, u64)>,
    pub books: BTreeMap<SpotAsset, Book>,
}

impl SpotOrderState {
    pub fn book_mut(&mut self, pair: SpotAsset) -> &mut Book {
        self.books
            .entry(pair)
            .or_insert_with(|| Book::new_with_kind(BookKind::Spot))
    }

    /// 0x38d2790 retains only nonzero side prices, then appends the
    /// last trade word unconditionally before taking the median.
    pub(crate) fn reference(&self, pair: SpotAsset) -> u64 {
        let Some(book) = self.books.get(&pair) else {
            return 0;
        };
        let (bid, ask) = book.bbo();
        let last = book.last_trade_px().map_or(0, |px| px.0);
        let median = match (bid, ask) {
            (Some(b), Some(a)) => {
                let mut prices = [b.0, a.0, last];
                prices.sort_unstable();
                prices[1]
            }
            (Some(px), None) | (None, Some(px)) => px.0.midpoint(last),
            (None, None) => last,
        };
        if median == 0 {
            last
        } else {
            median
        }
    }
}

pub type SpotOrder = PreparedOrder<SpotAsset>;

impl SpotOrder {
    pub fn prepared_row(&self) -> PreparedRow {
        self.payload(self.asset.0)
    }
}

fn convert(raw: u64, decimals: u8, error: u16) -> Result<u64, OrderError> {
    let exponent = 8_u8
        .checked_sub(decimals)
        .ok_or(OrderError::Status(error))?;
    let divisor = 10_u64.pow(u32::from(exponent));
    if !raw.is_multiple_of(divisor) || (error == 0x69 && raw == 0) {
        return Err(OrderError::Status(error));
    }
    Ok(raw / divisor)
}

impl Exchange {
    /// Ordinary pairs and indexed outcomes after the dispatcher's shared market checks.
    pub fn prepare_spot_order(
        &self,
        row: &[u8; 56],
        context: &OrderContext,
        state: &AccountState,
    ) -> Result<SpotOrder, OrderError> {
        let external = u32::from_le_bytes(row[32..36].try_into().unwrap());
        let (asset, outcome) = self.resolve_spot_asset(external, state)?;
        let pair = self
            .spot_meta
            .universe
            .get(asset.0 as usize)
            .ok_or(OrderError::Status(0x195))?;
        if row[53] > 1
            || row[54] > 1
            || row[36] > 1
            || row[9] > 2
            || (row[9] == 2 && row[0] > 4)
            || (row[9] != 2 && row[8] > 1)
        {
            return Err(OrderError::InvalidLayout);
        }
        let reduce = row[54] == 1;
        if !reduce && PROTECTED_VAULT_SET_A.contains(&context.user) {
            return Err(OrderError::Status(0x19c));
        }
        let word = |offset| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let decimals = self
            .spot_meta
            .pair_price_decimals(asset)
            .map_err(OrderError::Metadata)?;
        let price = convert(word(16), decimals, 0x69)?;
        let size_decimals = self
            .spot_meta
            .pair_base_sz_decimals(asset)
            .map_err(OrderError::Metadata)?;
        let lots = convert(word(24), size_decimals, 0x6a)?;
        let order_type = if row[9] == 2 {
            PreparedType::Limit(row[0])
        } else {
            PreparedType::Trigger {
                price: convert(word(0), decimals, 0x69)?,
                market: row[8] != 0,
                kind: row[9],
            }
        };
        // 0x22e7f80 checks the quote before rejecting reduce-only or vault users.
        if lots == 0 {
            return Err(OrderError::Status(0x62));
        }
        if self.spot_orders.quote_halted.get(&pair.quote) != Some(&false) {
            return Err(OrderError::Status(0x75));
        }
        if reduce {
            return Err(OrderError::Status(0x103));
        }
        if state.vaults.rows.contains_key(&context.user) {
            return Err(OrderError::Status(0x1d));
        }
        if let Some(id) = outcome {
            if self.spot_orders.classified.contains(&pair.base) {
                return Err(OrderError::Status(0x195));
            }
            if self.outcome.flagged || state.outcomes.paused {
                return Err(OrderError::OutcomePaused(7));
            }
            if state
                .outcomes
                .associations
                .get(&id)
                .and_then(|key| state.outcomes.questions.get(key))
                .is_some_and(|q| q.fallback == id)
            {
                return Err(OrderError::Status(0x192));
            }
        }
        // Clearinghouse +0x510, identified by 0x3bfd161.
        let max = state
            .rewards
            .spot
            .token_to_max_supply
            .get(&(pair.base.0 as usize))
            .ok_or(OrderError::Status(0x6a))?;
        if self
            .spot_meta
            .checked_sz_to_wei(pair.base, lots)
            .map_err(OrderError::Metadata)?
            .is_none_or(|wei| wei > max / 2)
        {
            return Err(OrderError::Status(0x6b));
        }
        let client_id = (row[36] == 1).then(|| row[37..53].try_into().unwrap());
        if client_id == Some([0; 16]) {
            return Err(OrderError::Status(0x84));
        }
        let side = Side::from_raw_byte(row[53] ^ 1);
        let prices = self.spot_order_prices(asset, state)?;
        let oracle = prices.reference;
        let tick = |px| {
            if outcome.is_some() {
                OUTCOME_TICK
            } else {
                tick_size_with_cap(px, 10_u64.pow(u32::from(decimals)))
            }
        };
        let aligned = |px: u64| px <= 1_000_000_000_000_000 && px.is_multiple_of(tick(px));
        let rejection = |reason| OrderError::Market {
            external,
            reason: (1_u64 << 63) + reason,
        };
        let (reference, adjusted, factor) = match order_type {
            PreparedType::Limit(4) => return Err(OrderError::Status(0x85)),
            PreparedType::Limit(tif) => (oracle, price, if matches!(tif, 1 | 3) { 1 } else { 10 }),
            PreparedType::Trigger {
                price: trigger,
                market,
                ..
            } => {
                if !aligned(trigger) {
                    return Err(rejection(9));
                }
                let bound = if market {
                    price.max(market_bound(trigger, side, tick))
                } else {
                    price
                };
                (trigger, bound, 10)
            }
        };
        let worst = price.max(oracle).max(reference);
        if u128::from(worst) * u128::from(lots) > u128::from(u64::MAX / 10) {
            return Err(OrderError::Status(0x6d));
        }
        let cap: u64 = 50_000_000_000_000 * factor;
        if u128::from(adjusted) * u128::from(lots) > u128::from(cap) {
            return Err(OrderError::Notional {
                limit_bits: (cap as f64 / 100_000_000.0).to_bits(),
            });
        }
        let prepared = SpotOrder {
            lots,
            price,
            order_type,
            asset,
            side,
            reduce_only: false,
            client_id,
        };
        if outcome.is_some() {
            self.check_outcome_minimum(&prepared, external, prices, context, state)?;
        }
        if !aligned(price) {
            return Err(rejection(0));
        }
        let mode = context.trading_mode();
        if mode != 2 && order_type != PreparedType::Limit(0) {
            return Err(OrderError::TradingMode(mode));
        }
        if outcome.is_some() {
            if price > OUTCOME_UNIT - OUTCOME_TICK {
                return Err(OrderError::Status(0x100));
            }
        } else if let GateOutcome::BandRefused { payload_bits } =
            band_outcome(price, reference, context.band)
        {
            return Err(OrderError::Band {
                percent_bits: payload_bits,
            });
        }
        Ok(prepared)
    }

    /// 0x294d730 collects all costs before 0x2c2e7e0 checks HYPE. The
    /// product is already in quote wei on this path.
    pub fn spot_priority_requirement(
        &self,
        rows: &[SpotOrder],
        bid: u32,
        accounts: &AccountState,
    ) -> Result<u64, OrderError> {
        let mut costs = Vec::with_capacity(rows.len());
        for row in rows {
            if row.lots == 0 {
                return Err(OrderError::Status(0x62));
            }
            let Some((Some(b), Some(a))) = self.spot_orders.books.get(&row.asset).map(Book::bbo)
            else {
                return Err(OrderError::MissingMidpoint {
                    external: self.external_spot(row.asset, accounts)?,
                });
            };
            let cost = row
                .price
                .max(b.0.midpoint(a.0))
                .checked_mul(row.lots)
                .filter(|&n| n < i64::MAX as u64)
                .ok_or(OrderError::Status(0x6d))?;
            costs.push((row.asset, cost));
        }
        let hype = Token(
            self.end_state
                .special_token
                .ok_or(OrderError::Status(0x10a))?,
        );
        let mut total = 0_u64;
        for (asset, cost) in costs {
            let pair = self
                .spot_meta
                .universe
                .get(asset.0 as usize)
                .ok_or(OrderError::InvalidLayout)?;
            total = total
                .checked_add(self.priority_quote(pair.quote, cost)?)
                .ok_or(OrderError::Status(0x6d))?;
        }
        self.required_balance(hype, total, bid)
    }

    /// 0x2d40ae0. All row errors precede unsupported order types, then
    /// builder approval and finally the positive-priority check.
    pub fn validate_spot_orders(
        &self,
        batch: &Batch,
        context: &OrderContext,
        accounts: &OrderAccounts<'_>,
        state: &AccountState,
    ) -> Result<Vec<SpotOrder>, OrderError> {
        if !matches!(batch.first_market, Market::Spot(_)) {
            return Err(OrderError::PerpBatch);
        }
        let mut orders = Vec::new();
        for row in &batch.rows {
            if row[54] == 2 {
                break;
            }
            orders.push(self.prepare_spot_order(row, context, state)?);
        }
        if matches!(batch.grouping, Grouping::P(bid) if bid > 100_000_000) {
            return Err(OrderError::Status(0xb6));
        }
        if orders.is_empty() {
            return Err(OrderError::Status(0x6e));
        }
        if orders
            .iter()
            .any(|r| matches!(r.order_type, PreparedType::Trigger { .. }))
        {
            return Err(OrderError::UnsupportedSpot("Placing trigger orders"));
        }
        if matches!(
            batch.grouping,
            Grouping::NormalTpsl | Grouping::PositionTpsl
        ) {
            return Err(OrderError::UnsupportedSpot("TP/SL"));
        }
        let owner = batch
            .builder
            .as_ref()
            .map(|builder| self.authorize_builder_fee(context.user, builder, accounts, 1000))
            .transpose()?;
        if let Grouping::P(bid @ 1..) = batch.grouping {
            let key = match owner {
                Some(id) => id,
                None => accounts.owner(context.user)?,
            };
            let required = self.spot_priority_requirement(&orders, bid, state)?;
            if required > state.staking.available_to_delegate(&key) {
                return Err(OrderError::Status(0xb8));
            }
        }
        Ok(orders)
    }
}
