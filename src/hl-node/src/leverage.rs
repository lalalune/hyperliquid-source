//! `updateLeverage`: the leverage and the margin mode of an account in one
//! market.
//!
//! The dispatcher checks are those of `action_dispatch`. The gate (`0x447c7d0`)
//! and its writer (`0x4203000`) are in `update`. An open position has checks of
//! its own in `check_open`.

use std::borrow::Cow;
use std::collections::BTreeMap;

use action_wire::Address;
use clearinghouse::leverage_aggregate;
use clearinghouse::margin_user_state::{
    BUILTIN_MARGIN_TABLE_ID_LIMIT, MarginRequirement, MarginTable, MarginTableStore, MarginTier,
    PositionMarginInput, PositionMarginSummary, position_margin_summary,
};
use dex_registry::registry::Pdi;
use exchange::action_dispatch::accounts::AccountState;
use exchange::action_dispatch::selection::{ActionView, DispatchError, HandlerArgs, SelectorState};
use exchange::funding_settlement::FundingAccount;
use exchange::funding_settlement_user::Position;
use exchange::margin_acceptance::PositionTerms;
use exchange::orchestrator::{Exchange, PerpDexClearinghouse};
use exchange::perp_trade_limits::TradeTier;
use info_api::position::RowInput;
use node115_assets::PerpAsset;

use crate::usd;

/// The tag word of router arm 39.
const UPDATE_LEVERAGE: u64 = 0x86 + 39;

const TAG_INVALID_LEVERAGE: u16 = 0x46;
pub(crate) const TAG_NO_MARKET: u16 = 0x64;
const TAG_OTHER_MODE: u16 = 0x48;
const TAG_CROSS_MARGIN: u16 = 0x49;
const TAG_ISOLATED_MARGIN: u16 = 0x4a;
const TAG_TABLE_MARGIN: u16 = 0x52;
const TAG_POSITION_TOO_LARGE: u16 = 0x53;
/// The largest leverage to choose with a margin table without tiers.
pub(crate) const MAX_WITHOUT_TIERS: u8 = 3;

/// The fields of an `updateLeverage`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub asset: u32,
    pub is_cross: bool,
    /// Not 0, which #115 does not decode (`0x1fef1d0`).
    pub leverage: u32,
}

/// What an account chose for a market, or got there with its first trade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub is_cross: bool,
    pub leverage: u32,
    /// The margin table of the market at that time.
    pub margin_table: u32,
}

impl Choice {
    /// The position of size 0 that #115 has for it.
    pub(crate) fn position(&self) -> (Position, PositionTerms) {
        let position = Position {
            margin_mode: (!self.is_cross).into(),
            isolated_balance: 0,
            size: 0,
            funding_accumulators: [0; 3],
        };
        (position, PositionTerms { leverage: self.leverage, table_id: self.margin_table })
    }
}

/// The tiers of a margin table (`0x3c43150`): IDs below 50 are built in
/// (ID 0 empty, otherwise one tier at bound 0 with `max_leverage = id`),
/// and larger IDs must be stored. The stored map alone has no built-ins,
/// as `perp_trade_limits` and `activeAssetData` already account for.
pub(crate) fn tiers<'a>(
    house: &'a PerpDexClearinghouse,
    id: u32,
) -> Result<Cow<'a, [TradeTier]>, String> {
    if id < BUILTIN_MARGIN_TABLE_ID_LIMIT {
        let tiers = if id == 0 {
            Vec::new()
        } else {
            vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage: id as u8,
                    maintenance_deduction: 0,
                },
                cap: None,
            }]
        };
        return Ok(Cow::Owned(tiers));
    }
    house
        .margin
        .trade_tiers
        .get(&id)
        .map(|tiers| Cow::Borrowed(tiers.as_slice()))
        .ok_or_else(|| "a margin table is not stored".to_owned())
}

/// The outer error refuses the block, and the inner one is a #115 tag.
pub(crate) fn update(ex: &mut Exchange, user: Address, request: Request) -> Result<Result<(), u16>, String> {
    let house = &mut ex.dex_registry.get_mut(Pdi(0)).map_err(|e| format!("{e:?}"))?.clearinghouse;
    let mut bytes = [0; 0x18];
    bytes[..8].copy_from_slice(&UPDATE_LEVERAGE.to_le_bytes());
    bytes[8..0xc].copy_from_slice(&request.leverage.to_le_bytes());
    bytes[0xc..0x10].copy_from_slice(&request.asset.to_le_bytes());
    bytes[0x10] = request.is_cross.into();
    let action = ActionView::inline(&bytes);
    let (accounts, selector) = (&mut AccountState::default(), SelectorState::default());
    let markets = house.perp_meta.universe.len();
    let market = usd::admitted(accounts, action, user, &selector, markets, BTreeMap::new(), |_, call, _| {
        match call.arguments {
            HandlerArgs::UpdateUserLeverage { perp, .. } => Ok(perp),
            _ => Err(DispatchError::InvalidRows),
        }
    });
    let market = match market {
        Err(DispatchError::AssetOutOfRange(_)) => return Ok(Err(TAG_NO_MARKET)),
        other => match usd::tagged(other)? {
            Ok(market) => market,
            Err(tag) => return Ok(Err(tag)),
        },
    };

    // Markets here have no mark for isolated margin only, which is `0x47`.
    let margin_table = *house.margin.table_ids.get(market).ok_or("a market without a margin table")?;
    let tiers = tiers(house, margin_table)?;
    let largest = tiers.first().map_or(MAX_WITHOUT_TIERS, |tier| tier.margin.max_leverage);
    if request.leverage > largest.into() {
        return Ok(Err(TAG_INVALID_LEVERAGE));
    }
    let Request { is_cross, leverage, .. } = request;
    let choice = Choice { is_cross, leverage, margin_table };
    let (mut position, terms) = choice.position();
    let asset = PerpAsset(market as u64);
    let account = house.funding.accounts.get(&user);
    if let Some(old) = account.and_then(|account| account.positions.get(&asset.0)).cloned() {
        if old.size != 0 {
            if let Err(tag) = check_open(house, user, asset, &old, choice)? {
                return Ok(Err(tag));
            }
            // The mode is the same, so the isolated balance stays.
            position = old;
        } else {
            position.funding_accumulators = old.funding_accumulators;
        }
    }
    // An account without a row gets one.
    house.funding.accounts.entry(user).or_default().positions.insert(asset.0, position);
    house.margin.terms.insert((user, asset), terms);
    // Resting orders now hold the margin of the new leverage.
    leverage_aggregate::update(&mut house.margin.leverage_index, &user, asset.0, leverage)
        .map_err(|e| format!("{e:?}"))?;
    Ok(Ok(()))
}

/// The checks of `0x447c7d0` for a position with a size. The margin of resting
/// orders does not count.
fn check_open(
    house: &PerpDexClearinghouse,
    user: Address,
    asset: PerpAsset,
    position: &Position,
    choice: Choice,
) -> Result<Result<(), u16>, String> {
    let is_cross = position.margin_mode == 0;
    if choice.is_cross != is_cross {
        return Ok(Err(TAG_OTHER_MODE));
    }
    let old = *house.margin.terms.get(&(user, asset)).ok_or("a position without a leverage")?;
    let tiers = tiers(house, choice.margin_table)?;
    let leverages = tiers.iter().map(|tier| (tier.margin.lower_bound, tier.margin.max_leverage)).collect();
    let mark = *house.oracle_prices.get(asset.0 as usize).ok_or("a market without a price")?;
    let input = RowInput {
        size: position.size,
        mark: mark.try_into().map_err(|_| "a negative price")?,
        entry: 0,
        isolated: !is_cross,
        leverage: choice.leverage,
        raw_usd: position.isolated_balance,
    };
    if choice.leverage > input.max_leverage(&leverages).into() {
        return Ok(Err(TAG_POSITION_TOO_LARGE));
    }
    let new = PositionTerms { leverage: choice.leverage, table_id: choice.margin_table };
    let account = house.funding.accounts.get(&user).ok_or("a position without an account")?;
    let lacks = |requirement| available(house, account, user, asset, new, requirement).map(|left| left < 0);
    if new.table_id != old.table_id && lacks(MarginRequirement::Maintenance)? {
        return Ok(Err(TAG_TABLE_MARGIN));
    }
    if new.leverage < old.leverage && lacks(MarginRequirement::Initial)? {
        return Ok(Err(if is_cross { TAG_CROSS_MARGIN } else { TAG_ISOLATED_MARGIN }));
    }
    Ok(Ok(()))
}

/// What `account` of `user` has left above the margin with `new` as the terms
/// of `asset` (`0x3beb700`): of all cross positions, or of an isolated one
/// alone.
pub(crate) fn available(
    house: &PerpDexClearinghouse,
    account: &FundingAccount,
    user: Address,
    asset: PerpAsset,
    new: PositionTerms,
    requirement: MarginRequirement,
) -> Result<i64, String> {
    let isolated = account.positions.get(&asset.0).is_some_and(|position| position.margin_mode != 0);
    let (mut value, mut required) = (if isolated { 0 } else { account.cross_balance }, 0u64);
    for (&key, position) in &account.positions {
        let counts = if isolated { key == asset.0 } else { position.margin_mode == 0 };
        if !counts {
            continue;
        }
        let terms = house.margin.terms.get(&(user, PerpAsset(key)));
        let terms = if key == asset.0 { new } else { *terms.ok_or("a position without a leverage")? };
        let mut tables = MarginTableStore::new();
        if let Some(tiers) = house.margin.trade_tiers.get(&terms.table_id) {
            // #115 stops where it needs the maintenance margin of a table
            // without tiers (`0x38b55e4`), so that refuses the block.
            let table = if tiers.is_empty() {
                Ok(MarginTable::default())
            } else {
                MarginTable::from_tiers(tiers.iter().map(|tier| tier.margin))
            };
            tables.insert_custom(terms.table_id, table.map_err(|e| format!("{e:?}"))?);
        }
        let input = PositionMarginInput {
            is_isolated: isolated,
            leverage: terms.leverage,
            raw_usd: position.isolated_balance,
            szi: position.size,
            margin_table_id: terms.table_id,
        };
        let mark = *house.oracle_prices.get(key as usize).ok_or("a market without a price")?;
        // Only `InitialCapped` uses the cap, the byte at +0x509.
        let cap = house.margin.max_cross_leverage;
        let summary = position_margin_summary(&input, mark, requirement, cap, &tables);
        let (worth, margin) = match summary.map_err(|e| format!("{e:?}"))? {
            PositionMarginSummary::Cross { ntli, margin_required, .. } => (ntli, margin_required),
            PositionMarginSummary::Isolated { account_value, margin_required, .. } => (account_value, margin_required),
        };
        value = value.saturating_add(worth);
        required = required.saturating_add(margin);
    }
    let required = required.try_into().map_err(|_| "a margin out of range")?;
    Ok(value.saturating_sub(required))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perp_ledger::{self, PerpLedger, PerpMarket};
    use crate::trades::Venue;
    use action_wire::user::orders::{Grouping, Order, OrderId, OrderType, Quantity, TimeInForce};
    use clearinghouse::margin_user_state::MarginTier;
    use clearinghouse::spot_clearinghouse::SpotClearinghouse;
    use exchange::perp_trade_limits::TradeTier;
    use exchange::trading::OrderError;
    use node115_orderbook::Books;

    const NOW: u64 = 1_735_689_600_000;
    const USER: Address = [1; 20];

    /// The error has the number of the market.
    fn no_margin(external: u32) -> Result<u64, OrderError> {
        Err(OrderError::Market { external: external.into(), reason: 1 << 63 | 3 })
    }

    struct State {
        perps: PerpLedger,
        books: Books<u32>,
    }

    impl State {
        /// Two markets at 1 USD with 25x leverage, 10x from 100 USD on, and 2.5
        /// USD for `USER`.
        fn new() -> Self {
            let market = |name: &str| PerpMarket {
                name: name.into(),
                sz_decimals: 2,
                margin_table: 50,
                oracle_px: 10_000,
                mark_px: 10_000,
            };
            let tier = |lower_bound, max_leverage| TradeTier {
                margin: MarginTier { lower_bound, max_leverage, maintenance_deduction: 0 },
                cap: None,
            };
            let mut perps = PerpLedger::default();
            perps.markets = vec![market("ABC"), market("DEF")];
            perps.margin_tables.insert(50, vec![tier(0, 25), tier(100_000_000, 10)]);
            perps.price_band = 0.5;
            perps.balances.insert(USER, 2_500_000);
            Self { perps, books: Books::new() }
        }

        fn run<R>(&mut self, operation: impl FnOnce(&mut Venue, &PerpLedger) -> Result<R, String>) -> R {
            self.perps.with_exchange(&mut self.books, |ex, perps, _| operation(ex, perps)).unwrap()
        }

        fn set(&mut self, asset: u32, is_cross: bool, leverage: u32) -> Result<(), u16> {
            self.run(|ex, _| update(ex, USER, Request { asset, is_cross, leverage }))
        }

        /// A bid for 10 USD.
        fn bid(&mut self, asset: u32) -> Result<u64, OrderError> {
            let order = Order {
                asset,
                is_buy: true,
                price: Quantity::from_atoms(100_000_000).unwrap(),
                size: Quantity::from_atoms(1_000_000_000).unwrap(),
                reduce_only: false,
                order_type: OrderType::Limit(TimeInForce::Gtc),
                cloid: None,
            };
            let batch = perp_ledger::batch(&[order], Grouping::Na, None).unwrap();
            self.run(|ex, perps| perp_ledger::place(ex, perps, USER, NOW, &batch, &perp_ledger::BuilderTerms::of(USER))).unwrap().remove(0)
        }

        fn held(&self) -> u64 {
            self.perps.reserved_margin(&USER)
        }
    }

    #[test]
    fn the_leverage_sets_the_margin_of_later_orders() {
        for is_cross in [true, false] {
            let mut s = State::new();
            // Without a choice it is 20.
            s.bid(0).unwrap();
            assert_eq!(s.held(), 500_000);
            assert_eq!(s.set(1, is_cross, 5), Ok(()));
            assert_eq!(s.held(), 500_000);
            s.bid(1).unwrap();
            assert_eq!(s.held(), 2_500_000);
            assert_eq!((s.bid(1), s.bid(0)), (no_margin(1), no_margin(0)));
            let choice = Choice { is_cross, leverage: 5, margin_table: 50 };
            assert_eq!((s.perps.leverage(&USER, 0), s.perps.leverage(&USER, 1)), (None, Some(choice)));
        }
    }

    #[test]
    fn resting_orders_hold_the_margin_of_the_new_leverage() {
        let mut s = State::new();
        let oid = s.bid(0).unwrap();
        for (is_cross, leverage, held) in [(true, 10, 1_000_000), (false, 25, 400_000), (true, 25, 400_000)] {
            assert_eq!(s.set(0, is_cross, leverage), Ok(()));
            assert_eq!(s.held(), held);
        }
        // Without a position there is no check of the balance.
        assert_eq!(s.set(0, true, 1), Ok(()));
        assert_eq!(s.held(), 10_000_000);
        assert_eq!(s.bid(1), no_margin(1));
        let spot = &mut SpotClearinghouse::default();
        let withdrawn = s.run(|ex, _| {
            let house = &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse;
            usd::class_transfer(house, spot, &Default::default(), USER, "0.000001", false)
        });
        assert_eq!(withdrawn, Err(0x34));
        s.run(|ex, _| perp_ledger::cancel(ex, &USER, 0, OrderId::Numeric(oid))).unwrap();
        assert_eq!(s.held(), 0);
        assert!(s.bid(1).is_ok());
    }

    #[test]
    fn an_isolated_order_ignores_the_leverage_of_a_cross_market() {
        let mut s = State::new();
        assert_eq!((s.set(0, true, 2), s.set(1, false, 10)), (Ok(()), Ok(())));
        s.bid(1).unwrap();
        assert_eq!(s.held(), 1_000_000);
    }

    #[test]
    fn a_stored_leverage_is_not_zero() {
        let mut perps = PerpLedger::default();
        for (leverage, valid) in [(1, true), (0, false)] {
            perps.leverages = [((USER, 0), Choice { is_cross: true, leverage, margin_table: 50 })].into();
            let bytes = perps.encode_leverages();
            assert_eq!(PerpLedger::default().decode_leverages(&mut &bytes[..]).is_ok(), valid);
        }
    }

    #[test]
    fn requests_are_refused_with_the_tags_of_node_115() {
        let mut s = State::new();
        for (asset, leverage, tag) in [
            // The first tier counts, not the last.
            (0, 26, 0x46),
            (0, u32::MAX, 0x46),
            (2, 26, 0x64),
            (9_999, 1, 0x64),
            // There is no spot pair and no second DEX.
            (10_000, 1, 0x195),
            (110_000, 1, 0x64),
            (100_000_000, 1, 0x195),
        ] {
            assert_eq!(s.set(asset, true, leverage), Err(tag), "{asset} {leverage}");
        }
        assert!(s.perps.leverages.is_empty());
        assert_eq!(s.set(1, true, 25), Ok(()));
        s.perps.margin_tables.insert(50, vec![]);
        assert_eq!((s.set(1, true, 4), s.set(1, true, 3)), (Err(0x46), Ok(())));
    }

    #[test]
    fn a_builtin_margin_table_needs_no_stored_tiers() {
        let mut s = State::new();
        // Only the custom table 50 is stored. Market 0 names built-in 25
        // (one tier, max leverage 25) and market 1 the empty built-in 0.
        s.perps.markets[0].margin_table = 25;
        s.perps.markets[1].margin_table = 0;
        assert_eq!(s.set(0, true, 26), Err(0x46));
        assert_eq!(s.set(0, true, 25), Ok(()));
        assert_eq!(s.set(1, true, 4), Err(0x46));
        assert_eq!(s.set(1, true, 3), Ok(()));
        let choice = |leverage, margin_table| Some(Choice { is_cross: true, leverage, margin_table });
        assert_eq!(s.perps.leverage(&USER, 0), choice(25, 25));
        assert_eq!(s.perps.leverage(&USER, 1), choice(3, 0));
    }

    #[test]
    fn an_account_without_a_perpetual_balance_gets_a_row() {
        let mut s = State::new();
        s.perps.balances.clear();
        assert_eq!(s.set(0, true, 26), Err(0x46));
        assert!(s.perps.balances.is_empty());
        assert_eq!(s.set(0, true, 25), Ok(()));
        assert_eq!(s.perps.balances, [(USER, 0)].into());
    }
}
