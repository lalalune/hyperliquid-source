//! Perpetual trade limits, node #115 0x447fe90.
//! See RE-010-node115-exchange-perp-trade-limits for inputs and exclusions.
use crate::{
    funding_settlement::FundingAccount,
    margin_acceptance::MarginState,
    orchestrator::{Exchange, PerpDexClearinghouse},
    perp_match_entry::PerpMatchEntry,
    perp_rest_risk::{margin, TradeLimits},
    trading::OrderError,
    Address,
};
use clearinghouse::margin_user_state::{
    available_margin_isolated, position_margin_summary, MarginRequirement as Requirement,
    MarginTable, MarginTableStore, MarginTier, PositionMarginInput, PositionMarginSummary,
    BUILTIN_MARGIN_TABLE_ID_LIMIT,
};
use dex_registry::registry::Pdi;
use node115_assets::{PerpAsset, Side};
use node115_fees::is_privileged_open_order_address;
use OrderError::InvalidLayout;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TradeTier {
    pub margin: MarginTier,
    /// Optional upper notional at tier value +0/+8.
    pub cap: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TradeKind {
    Match,
    Resting { lots: u64, reduce_only: bool },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TradeRequest {
    pub user: Address,
    pub asset: PerpAsset,
    pub side: Side,
    pub price: u64,
    pub kind: TradeKind,
    pub fee_rate: f64,
    pub extra_balance: Option<i64>,
}

impl TradeRequest {
    pub(crate) fn resting(entry: &PerpMatchEntry) -> Self {
        let order = entry.pending.order;
        Self {
            user: order.user,
            asset: order.asset,
            side: order.side,
            price: entry.price.0,
            kind: TradeKind::Resting {
                lots: order.lots,
                reduce_only: order.reduce_only,
            },
            fee_rate: 0.,
            extra_balance: None,
        }
    }
}

impl MarginState {
    /// Resolve `0x3c43150`: IDs in `1..50` are built-in single-tier tables
    /// (`max_leverage = id`), while IDs `>= 50` look up `trade_tiers`.
    pub(crate) fn tiers(&self, id: u32) -> Result<std::borrow::Cow<'_, [TradeTier]>, OrderError> {
        if id < BUILTIN_MARGIN_TABLE_ID_LIMIT {
            let max_leverage = u8::try_from(id).map_err(|_| InvalidLayout)?;
            if max_leverage == 0 {
                return Err(InvalidLayout);
            }
            return Ok(std::borrow::Cow::Owned(vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage,
                    maintenance_deduction: 0,
                },
                cap: None,
            }]));
        }
        let tiers = self.trade_tiers.get(&id).ok_or(InvalidLayout)?;
        if tiers.is_empty()
            || tiers.iter().any(|t| t.margin.max_leverage == 0)
            || tiers
                .windows(2)
                .any(|t| t[0].margin.lower_bound >= t[1].margin.lower_bound)
        {
            return Err(InvalidLayout);
        }
        Ok(std::borrow::Cow::Borrowed(tiers))
    }

    fn position(
        &self,
        account: &FundingAccount,
        user: Address,
        asset: PerpAsset,
    ) -> Result<Option<PositionMarginInput>, OrderError> {
        let Some(p) = account.positions.get(&asset.0) else {
            return Ok(None);
        };
        let terms = self.terms.get(&(user, asset)).ok_or(InvalidLayout)?;
        if p.margin_mode > 1 || terms.leverage == 0 {
            return Err(InvalidLayout);
        }
        Ok(Some(PositionMarginInput {
            is_isolated: p.margin_mode == 1,
            leverage: terms.leverage,
            raw_usd: p.isolated_balance,
            szi: p.size,
            margin_table_id: terms.table_id,
        }))
    }
}

struct AccountRisk<'a> {
    house: &'a PerpDexClearinghouse,
    account: &'a FundingAccount,
    order: TradeRequest,
    position: PositionMarginInput,
    oracle: i64,
    first_leverage: u8,
}

impl PerpDexClearinghouse {
    // 0x3beb980 with the isolated-position inclusion byte clear. The native
    // iterator visits positions in ascending key order even for a wrapped ring.
    pub(crate) fn cross_margin(
        &self,
        account: &FundingAccount,
        user: Address,
        asset: PerpAsset,
        requirement: Requirement,
        tables: &MarginTableStore,
    ) -> Result<(i64, i64), OrderError> {
        self.cross_margin_from(
            account,
            user,
            asset,
            requirement,
            tables,
            account.cross_balance,
            || {},
        )
    }

    pub(crate) fn cross_margin_from(
        &self,
        account: &FundingAccount,
        user: Address,
        asset: PerpAsset,
        requirement: Requirement,
        tables: &MarginTableStore,
        mut value: i64,
        mut on_value_overflow: impl FnMut(),
    ) -> Result<(i64, i64), OrderError> {
        let mut required = 0_u64;
        for (&key, p) in &account.positions {
            if p.margin_mode == 1 {
                continue;
            }
            let a = PerpAsset(key);
            if a.pdi() != asset.pdi() {
                return Err(InvalidLayout);
            }
            let input = self
                .margin
                .position(account, user, a)?
                .ok_or(InvalidLayout)?;
            let price = *self
                .oracle_prices
                .get(a.local_index() as usize)
                .ok_or(OrderError::MissingOracle(a))?;
            let PositionMarginSummary::Cross {
                ntli,
                margin_required,
                ..
            } = position_margin_summary(
                &input,
                price,
                requirement,
                self.margin.max_cross_leverage,
                tables,
            )
            .map_err(|_| InvalidLayout)?
            else {
                return Err(InvalidLayout);
            };
            // 0x3bebc68 reports each overflowing row before the next fold.
            value = value.checked_add(ntli).unwrap_or_else(|| {
                on_value_overflow();
                value.saturating_add(ntli)
            });
            required = required.saturating_add(margin_required);
        }
        Ok((value, required.try_into().map_err(|_| InvalidLayout)?))
    }

    pub(crate) fn trade_position(
        &self,
        account: &FundingAccount,
        user: Address,
        asset: PerpAsset,
    ) -> Result<PositionMarginInput, OrderError> {
        let state = &self.margin;
        let local = asset.local_index() as usize;
        let current = || state.table_ids.get(local).copied().ok_or(InvalidLayout);
        Ok(match state.position(account, user, asset)? {
            Some(p) => p,
            None => {
                let id = current()?;
                let tier = state.tiers(id)?[0].margin;
                PositionMarginInput {
                    is_isolated: self.match_bands.get(&asset).is_some_and(|b| b.flagged),
                    leverage: tier.max_leverage.min(20).into(),
                    szi: 0,
                    raw_usd: 0,
                    margin_table_id: id,
                }
            }
        })
    }
}

impl AccountRisk<'_> {
    fn cross(
        &self,
        requirement: Requirement,
        tables: &MarginTableStore,
    ) -> Result<(i64, i64), OrderError> {
        self.house.cross_margin(
            self.account,
            self.order.user,
            self.order.asset,
            requirement,
            tables,
        )
    }
    fn available(
        &self,
        requirement: Requirement,
        tables: &MarginTableStore,
    ) -> Result<i64, OrderError> {
        if self.position.is_isolated {
            return available_margin_isolated(
                self.order.asset.0 as usize,
                Some(&self.position),
                &self.house.oracle_prices,
                requirement,
                0,
                tables,
            )
            .map(|v| v.0)
            .map_err(|_| InvalidLayout);
        }
        let (value, required) = self.cross(requirement, tables)?;
        Ok(value.saturating_sub(required))
    }

    // 0x448067e. Recompute margin on the original account, without the
    // caller's optional adjustment. Loss tests use the first tier for the
    // slope but the position's notional tier for its margin requirement.
    fn losing_close(&self, diff: f64, fee: f64) -> Result<f64, OrderError> {
        let mut tables = MarginTableStore::new();
        let state = &self.house.margin;
        for (&key, p) in &self.account.positions {
            if self.position.is_isolated {
                if key != self.order.asset.0 {
                    continue;
                }
            } else if p.margin_mode == 1 {
                continue;
            }
            let id = state
                .terms
                .get(&(self.order.user, PerpAsset(key)))
                .ok_or(InvalidLayout)?
                .table_id;
            if id >= 50 {
                let rows = state.tiers(id)?;
                tables.insert_custom(
                    id,
                    MarginTable::from_tiers(rows.iter().map(|r| r.margin))
                        .map_err(|_| InvalidLayout)?,
                );
            }
        }
        let price = self.oracle as f64;
        let size = self.position.szi.unsigned_abs() as f64;
        let fee_price = fee * self.order.price as f64;
        let change = |leverage: f64| price / leverage + diff - fee_price;
        let tier = f64::from(self.first_leverage);
        if self.available(Requirement::Maintenance, &tables)? > 0 {
            if change(2. * tier) >= 0. {
                return Ok(size);
            }
            let balance = self.available(Requirement::Initial, &tables)?;
            let rate = change(self.position.leverage.into());
            if balance < 0 || rate >= 0. {
                return Ok(0.);
            }
            let q = ratio(balance, -rate);
            Ok(if q > size { 0. } else { q })
        } else {
            let balance = self.available(Requirement::Backstop, &tables)?;
            if balance < 0 {
                return Ok(0.);
            }
            let rate = change(3. * tier);
            Ok(if rate >= 0. {
                size
            } else {
                size.min(ratio(balance, -rate))
            })
        }
    }

    fn capacity(&self) -> Result<f64, OrderError> {
        let pos = &self.position;
        let mode = if pos.is_isolated {
            Requirement::InitialCapped
        } else {
            Requirement::Initial
        };
        let (value, required) = self.cross(mode, &MarginTableStore::new())?;
        let value = value.saturating_add(self.order.extra_balance.unwrap_or_default());
        // An isolated position's excess equity (added below) can fund a
        // trade even when the cross account value alone is negative.
        if value < 0 && !pos.is_isolated {
            return Ok(0.);
        }
        let available = value - required;
        let Some(mark) = self.oracle.checked_mul(pos.szi) else {
            return Ok(0.);
        };
        let isolated_balance = if pos.is_isolated {
            let Some(amount) = pos.raw_usd.checked_add(mark).filter(|&a| a >= 0) else {
                return Ok(0.);
            };
            amount
        } else {
            0
        };
        let price = self.oracle as f64;
        let diff = price - self.order.price as f64;
        let ask = self.order.side == Side::Ask;
        let diff = if ask { -diff } else { diff };
        let cost = price / f64::from(pos.leverage) - diff.min(0.);
        if pos.szi == 0 || (pos.szi > 0) != ask {
            // `available` is cross-only: cross positions contribute their
            // equity minus required margin to it, but an isolated position
            // is skipped by `cross`, so add its excess equity the same way.
            // The closing branch below already credits the full isolated
            // equity via `release`; without this, excess isolated margin
            // could fund a reversal but not an increase of the position.
            let available = if pos.is_isolated {
                let required_isolated = mark.unsigned_abs() / u64::from(pos.leverage);
                let excess = isolated_balance
                    .saturating_sub(i64::try_from(required_isolated).unwrap_or(i64::MAX));
                available.saturating_add(excess)
            } else {
                available
            };
            return Ok(ratio(available, cost));
        }
        let release = if pos.is_isolated {
            isolated_balance
        } else {
            if mark.unsigned_abs() >= i64::MAX as u64 {
                return Ok(0.);
            }
            mark.abs() / i64::from(pos.leverage)
        };
        let Some(trade) = i64::try_from(self.order.price)
            .ok()
            .and_then(|v| v.checked_mul(pos.szi))
        else {
            return Ok(0.);
        };
        let fee = self.order.fee_rate.max(0.);
        let charge = finite_signed(trade as f64 * fee)
            .checked_abs()
            .ok_or(InvalidLayout)?;
        let close = release
            .saturating_add(trade.saturating_sub(mark))
            .saturating_sub(charge);
        let total = available.saturating_add(close);
        if (if pos.is_isolated { close } else { total }) < 0 {
            return self.losing_close(diff, fee);
        }
        Ok(pos.szi.unsigned_abs() as f64 + ratio(total, cost))
    }
}

fn ratio(amount: i64, divisor: f64) -> f64 {
    if !divisor.is_finite() || divisor < 1e-15 {
        return 0.;
    }
    let q = amount.max(0) as f64 / divisor;
    if q.is_finite() {
        q
    } else {
        0.
    }
}

fn finite_signed(value: f64) -> i64 {
    if value.is_finite() {
        value as i64
    } else {
        0
    }
}

impl Exchange {
    /// 0x447fe90. The second limit includes the open-order margin debit.
    /// The first also enforces the selected tier's optional position cap.
    pub fn perp_trade_limits(&self, order: TradeRequest) -> Result<TradeLimits, OrderError> {
        let TradeRequest {
            user,
            asset,
            side,
            kind,
            ..
        } = order;
        let house = &self
            .dex_registry
            .get(Pdi(asset.pdi().0 as usize))
            .map_err(|_| InvalidLayout)?
            .clearinghouse;
        let local = asset.local_index() as usize;
        let oracle = *house
            .oracle_prices
            .get(local)
            .filter(|&&v| v > 0)
            .ok_or(OrderError::MissingOracle(asset))?;
        let state = &house.margin;
        let empty = FundingAccount::default();
        let account = house.funding.accounts.get(&user).unwrap_or(&empty);
        let current = || state.table_ids.get(local).copied().ok_or(InvalidLayout);
        let position = house.trade_position(account, user, asset)?;
        let privileged = is_privileged_open_order_address(&user);
        let resting = match kind {
            TradeKind::Resting {
                lots,
                reduce_only: false,
            } => Some(lots),
            _ => None,
        };
        let table_id = if resting.is_some() && !privileged {
            current()?
        } else {
            position.margin_table_id
        };
        let tiers = state.tiers(table_id)?;
        // 0x38b4f80 walks backwards by lower bound, with a first-tier
        // fallback in the caller when no tier permits this leverage.
        let tier = tiers
            .iter()
            .rev()
            .find(|t| u32::from(t.margin.max_leverage) >= position.leverage)
            .unwrap_or(&tiers[0]);
        let risk = AccountRisk {
            house,
            account,
            order,
            position,
            oracle,
            first_leverage: tiers[0].margin.max_leverage,
        };
        let mut second = finite_signed(risk.capacity()?).max(0) as u64;
        let oracle = oracle as u64;
        let size = position.szi.unsigned_abs();
        let ask = side == Side::Ask;
        let closes = position.szi != 0 && (position.szi > 0) == ask;
        let mut first = tier.cap.map(|cap| {
            let quantity = cap / oracle;
            if closes {
                quantity.checked_add(size).unwrap_or(0)
            } else {
                quantity.saturating_sub(size)
            }
        });
        if let Some(lots) = resting {
            // The side cap and 0x4480c14 debit both use the +0xa8 user.
            // Funding may own its only snapshot, as in protected updates.
            if let Some(ledger) = state
                .leverage_index
                .get(&user)
                .or_else(|| house.funding.leverage_users.get(&user))
            {
                let row = ledger.assets.get(&asset.0);
                let side = usize::from(ask);
                let held = row.map_or(0, |r| r.side_quantities[side]);
                if !closes || held.saturating_add(lots) > size {
                    let value = row.map_or(0, |r| r.side_values[side]);
                    first = first.map(|cap| cap.saturating_sub(value / oracle));
                    if !privileged {
                        let mut debit = ledger.aggregate;
                        if let Some(row) = row {
                            let previous = margin(row)?;
                            debit = debit
                                .saturating_add(value / u64::from(row.leverage))
                                .saturating_sub(previous);
                        }
                        second = second.saturating_sub(
                            debit.saturating_mul(position.leverage.into()) / oracle,
                        );
                    }
                }
            }
        }
        Ok(TradeLimits {
            first: first.unwrap_or(second).min(second),
            second,
        })
    }
}
