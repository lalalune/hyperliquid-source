//! `activeAssetData` (`/info` arm 12, query `0x2b7ca30` -> `0x2ed5b30`,
//! reply writer `0x2f13e00`) backed by live [`PerpLedger`] state.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Disassembled #115 provenance:
//! - `0x2975edb`: `coin.len() <= 100` (`MAX_DEX_NAME_LEN`, `cmp $0x65`) guard.
//! - `0x2b7ca30..0x2b7cdad`: `dex:coin` split (`0x43cd290`), DEX lookup,
//!   coin lookup (`0x421a8b0`), and zero/sentinel address masking (`0x7c93a9`).
//! - `0x2ed5b30..0x2ed62d8`: position/default leverage resolution (`0x42051d0`
//!   -> `0x420adb0`, clamped to 20x), per-side open-order margin debit
//!   (`0x4483920`), per-side trade limits (`0x2ef3f00`), `availableToTrade`
//!   branching (`szi != 0` notional/leverage vs `szi == 0` cross available
//!   margin `0x4479470` + `0x2f018d0`), and `sz_decimals` / `6 - sz_decimals`
//!   scaling (`0x6426a0` / `0x643528`).
//! - `0x2f13e00` via [`ActiveAssetDataSnapshot::to_json`]: #115 JSON writer.
//!
//! `research/work-items/RE-012-i11361-active-asset-data` interprets the whole query; the tests compare
//! both functions with its replies.

use std::collections::BTreeSet;

use action_wire::Address;
use clearinghouse::leverage_aggregate::Row;
use clearinghouse::margin_user_state::{
    BUILTIN_MARGIN_TABLE_ID_LIMIT, MarginRequirement, MarginTableStore, MarginTier,
    PositionMarginInput, PositionMarginSummary, position_margin_summary,
};
use dex_registry::registry::{Pdi, PerpDexSlot};
use exchange::funding_settlement::FundingAccount;
use exchange::orchestrator::PerpDexClearinghouse;
use exchange::perp_trade_limits::{TradeKind, TradeRequest, TradeTier};
use info_api::handler::MAX_DEX_NAME_LEN;
use info_api::response::extended::{ActiveAssetDataSnapshot, ActiveLeverage};
use info_api::response::wire_amount;
use node115_assets::{PerpAsset, Side};
use node115_fees::is_privileged_open_order_address;
use node115_orderbook::Books;

use crate::perp_deploy::Market;
use crate::perp_ledger::PerpLedger;

const USD: f64 = 1e6;
const POWERS: [f64; 7] = [1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6];

const ZERO_USER: Address = [0u8; 20];
/// Sentinel address at #115 `.rodata` `0x7c93a9` masked identically to zero (`0x2b7cb9f`, `0x2ed5b9f`).
const SENTINEL_USER: Address = [
    0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb,
    0x82, 0x94, 0xe5, 0x90, 0xee,
];

fn is_masked_user(user: &Address) -> bool {
    *user == ZERO_USER || *user == SENTINEL_USER
}

fn product(a: u64, b: u64) -> Option<u64> {
    a.checked_mul(b).filter(|&v| v < i64::MAX as u64)
}

/// Built-in table resolver matching #115 `0x3c43150` / `0x38dfb50`: IDs `1..50`
/// resolve to a single-tier table `[0, max_leverage = id]` regardless of the
/// custom map, while ID `0` has no tiers and fails closed.
fn populate_builtin_margin_tables(perps: &mut PerpLedger) {
    perps.margin_tables.remove(&0);
    let mut builtin_ids = BTreeSet::new();
    for market in &perps.markets {
        if market.margin_table > 0 && market.margin_table < BUILTIN_MARGIN_TABLE_ID_LIMIT {
            builtin_ids.insert(market.margin_table);
        }
    }
    for choice in perps.leverages.values() {
        if choice.margin_table > 0 && choice.margin_table < BUILTIN_MARGIN_TABLE_ID_LIMIT {
            builtin_ids.insert(choice.margin_table);
        }
    }
    for id in builtin_ids {
        perps.margin_tables.insert(
            id,
            vec![TradeTier {
                margin: MarginTier {
                    lower_bound: 0,
                    max_leverage: id as u8,
                    maintenance_deduction: 0,
                },
                cap: None,
            }],
        );
    }
}

/// Exposure margin of one resting-order row (`0x4483a08..0x4483b28` / `perp_rest_risk::margin`).
fn row_margin(row: &Row) -> Result<u64, String> {
    let side = usize::from(row.size <= 0);
    let other = 1 - side;
    let amount = row.side_values[other];
    let quantity = row.side_quantities[other];
    let opposite = || {
        if quantity == 0 || quantity > amount {
            return None;
        }
        let position = row.size.unsigned_abs();
        let value = product(row.price, position)?;
        let remaining = quantity.checked_sub(position.saturating_mul(2))?;
        let at_oracle = amount.checked_sub(value.checked_mul(2)?)?;
        let at_average = product(amount / quantity, remaining)?;
        Some(at_average.min(at_oracle))
    };
    let exposure = row.side_values[side].max(opposite().unwrap_or_default());
    exposure
        .checked_div(u64::from(row.leverage))
        .ok_or_else(|| "a leverage of zero".to_owned())
}

/// Per-side open-order margin debit (`0x4483920`).
fn side_open_order_margin(
    house: &PerpDexClearinghouse,
    user: &Address,
    asset: PerpAsset,
    side_idx: usize,
) -> Result<u64, String> {
    if is_privileged_open_order_address(user) {
        return Ok(0);
    }
    let Some(ledger) = house
        .margin
        .leverage_index
        .get(user)
        .or_else(|| house.funding.leverage_users.get(user))
    else {
        return Ok(0);
    };
    let Some(row) = ledger.assets.get(&asset.0) else {
        return Ok(ledger.aggregate);
    };
    if row.leverage == 0 {
        return Err("a leverage of zero".into());
    }
    let previous = row_margin(row)?;
    let added = ledger
        .aggregate
        .saturating_add(row.side_values[side_idx] / u64::from(row.leverage));
    Ok(added.saturating_sub(previous))
}

/// Cross available margin (`0x4479470` -> `0x3beb980` with `include_isolated = false`,
/// clamped to `>= 0` at `0x2ed5e4e..0x2ed5e55`).
fn cross_available_margin(
    house: &PerpDexClearinghouse,
    account: &FundingAccount,
    user: Address,
    requirement: MarginRequirement,
) -> Result<u64, String> {
    let tables = MarginTableStore::new();
    let mut value = account.cross_balance;
    let mut required = 0u64;
    for (&key, pos) in &account.positions {
        if pos.margin_mode == 1 {
            continue;
        }
        let a = PerpAsset(key);
        let terms = house
            .margin
            .terms
            .get(&(user, a))
            .ok_or_else(|| "a position without a leverage".to_owned())?;
        let input = PositionMarginInput {
            is_isolated: false,
            leverage: terms.leverage,
            raw_usd: pos.isolated_balance,
            szi: pos.size,
            margin_table_id: terms.table_id,
        };
        let price = *house
            .oracle_prices
            .get(a.local_index() as usize)
            .ok_or_else(|| "a market without a price".to_owned())?;
        let PositionMarginSummary::Cross { ntli, margin_required, .. } = position_margin_summary(
            &input,
            price,
            requirement,
            house.margin.max_cross_leverage,
            &tables,
        )
        .map_err(|e| format!("{e:?}"))?
        else {
            return Err("expected cross position summary".into());
        };
        value = value.saturating_add(ntli);
        required = required.saturating_add(margin_required);
    }
    let required = i64::try_from(required).map_err(|_| "margin required out of range".to_owned())?;
    Ok(value.saturating_sub(required).max(0) as u64)
}

/// The reply about `coin` of a created DEX, where no user has an account in this engine. The leverage is
/// then that of the asset (`0x42051d0` -> `0x420adb0`): its table's, but at most 20, and isolated unless
/// the margin mode is the normal one.
pub(crate) fn created_json(slot: &PerpDexSlot<Market>, user: Address, coin: &str) -> Result<String, String> {
    let house = &slot.clearinghouse.house;
    let records = &house.metadata.assets.records;
    let index = records.iter().position(|record| record.name[..] == *coin.as_bytes()).ok_or("unknown coin")?;
    let record = &records[index];
    // The second lane has the mark price (row +0x148, +0x20 of 0x60). #115 divides by it.
    let price = house.oracle.get(index).map_or(0, |lanes| lanes[1].values[0]);
    if price == 0 || i64::try_from(price).is_err() || record.decimals > 6 {
        return Err("a price of this DEX is not usable".into());
    }
    let table = super::deployed_dexs::margin_table(slot, record.key).ok_or("a margin table is not stored")?;
    // #115 panics for the built-in table 0, which has no tiers.
    let value = table.margin_tiers.first().ok_or("a margin table without tiers")?.max_leverage.min(20).into();
    let zero = || wire_amount(0.0);
    let leverage = if record.flag == 0 {
        ActiveLeverage::Cross { value }
    } else {
        ActiveLeverage::Isolated { value, raw_usd: zero() }
    };
    let snapshot = ActiveAssetDataSnapshot {
        leverage,
        max_trade_szs: [zero(), zero()],
        available_to_trade: [zero(), zero()],
        mark_px: wire_amount(price as f64 / POWERS[usize::from(6 - record.decimals)]),
    };
    Ok(snapshot.to_json(&user, coin))
}

/// Build the #115 `activeAssetData` JSON reply from a live [`PerpLedger`].
pub(super) fn json(perps: &PerpLedger, user: Address, coin: &str) -> Result<String, String> {
    if coin.len() > MAX_DEX_NAME_LEN {
        return Err("coin name exceeds 100 bytes".into());
    }
    let (dex, _) = coin.split_once(':').unwrap_or(("", coin));
    if !dex.is_empty() {
        return Err("unknown dex".into());
    }
    let (index, market) = perps
        .markets
        .iter()
        .enumerate()
        .find(|(_, market)| market.name == coin)
        .ok_or_else(|| "unknown coin".to_owned())?;
    if market.sz_decimals > 6 {
        return Err("sz_decimals out of range".into());
    }
    if market.mark_px == 0 || i64::try_from(market.mark_px).is_err() {
        return Err("mark price out of range".into());
    }

    let market_name = market.name.clone();
    let sz_decimals = market.sz_decimals;
    let mark_px = market.mark_px;
    let asset = PerpAsset(index as u64);

    let mut cloned = perps.clone();
    populate_builtin_margin_tables(&mut cloned);

    let mut empty_books = Books::new();
    cloned.with_exchange(&mut empty_books, |venue, _, _| {
        if is_masked_user(&user) {
            let house = &mut venue
                .ex
                .dex_registry
                .get_mut(Pdi(0))
                .map_err(|e| format!("{e:?}"))?
                .clearinghouse;
            house.funding.accounts.remove(&user);
            house.funding.leverage_users.remove(&user);
            house.margin.leverage_index.remove(&user);
            house.margin.terms.retain(|&(u, _), _| u != user);
        }

        let house = &venue
            .ex
            .dex_registry
            .get(Pdi(0))
            .map_err(|e| format!("{e:?}"))?
            .clearinghouse;
        let empty_account = FundingAccount::default();
        let account = house.funding.accounts.get(&user).unwrap_or(&empty_account);
        // `with_exchange` narrows each market's `mark_px` via `try_into().unwrap_or(0)`.
        // Fail closed if any cross position references a missing market or `mark_px > i64::MAX`,
        // matching `clearinghouse_state.rs` instead of silently valuing the position at 0.
        for (&key, pos) in &account.positions {
            if pos.margin_mode == 0 {
                let other = perps
                    .markets
                    .get(key as usize)
                    .ok_or_else(|| "a position without a market".to_owned())?;
                if i64::try_from(other.mark_px).is_err() {
                    return Err("mark price out of range".into());
                }
            }
        }
        let (is_isolated, leverage, raw_usd, szi) = match account.positions.get(&asset.0) {
            Some(pos) => {
                let terms = house
                    .margin
                    .terms
                    .get(&(user, asset))
                    .ok_or_else(|| "a position without a leverage".to_owned())?;
                if pos.margin_mode > 1 || terms.leverage == 0 {
                    return Err("invalid position margin state".into());
                }
                (pos.margin_mode == 1, terms.leverage, pos.isolated_balance, pos.size)
            }
            None => {
                let table_id = *house
                    .margin
                    .table_ids
                    .get(index)
                    .ok_or_else(|| "a market without a margin table".to_owned())?;
                let tiers = house
                    .margin
                    .trade_tiers
                    .get(&table_id)
                    .filter(|tiers| !tiers.is_empty() && tiers[0].margin.max_leverage > 0)
                    .ok_or_else(|| "a margin table is not stored".to_owned())?;
                let default_leverage = u32::from(tiers[0].margin.max_leverage.min(20));
                (false, default_leverage, 0, 0)
            }
        };

        let side_margins = [
            side_open_order_margin(house, &user, asset, 0)?,
            side_open_order_margin(house, &user, asset, 1)?,
        ];

        let abs_szi_plus_one = szi
            .unsigned_abs()
            .checked_add(1)
            .ok_or_else(|| "position size overflow".to_owned())?;
        let compute_side = |side: Side, side_idx: usize| -> Result<(u64, u64), String> {
            let limits = venue
                .ex
                .perp_trade_limits(TradeRequest {
                    user,
                    asset,
                    side,
                    price: mark_px,
                    kind: TradeKind::Resting {
                        lots: abs_szi_plus_one,
                        reduce_only: false,
                    },
                    fee_rate: 0.0,
                    extra_balance: None,
                })
                .map_err(|e| format!("{e:?}"))?;
            let side_qty = house
                .margin
                .leverage_index
                .get(&user)
                .or_else(|| house.funding.leverage_users.get(&user))
                .and_then(|u| u.assets.get(&asset.0))
                .map_or(0, |r| r.side_quantities[side_idx]);
            let closes = (szi > 0 && side == Side::Ask) || (szi < 0 && side == Side::Bid);
            let floor = if closes {
                let abs_i64 = i64::try_from(szi.unsigned_abs())
                    .map_err(|_| "position size out of range".to_owned())?;
                let qty_i64 = i64::try_from(side_qty)
                    .map_err(|_| "open order quantity out of range".to_owned())?;
                abs_i64 - qty_i64
            } else {
                0
            };
            let first_i64 = i64::try_from(limits.first)
                .map_err(|_| "trade limit out of range".to_owned())?;
            let second_i64 = i64::try_from(limits.second)
                .map_err(|_| "trade limit out of range".to_owned())?;
            Ok((first_i64.max(floor) as u64, second_i64.max(floor) as u64))
        };
        let (buy_sz, buy_second) = compute_side(Side::Bid, 0)?;
        let (sell_sz, sell_second) = compute_side(Side::Ask, 1)?;

        let available_to_trade = if szi != 0 {
            let lev = u64::from(leverage);
            let to_usd = |lots: u64| {
                let prod = product(mark_px, lots).unwrap_or(0);
                (prod / lev) as f64 / USD
            };
            [to_usd(buy_second), to_usd(sell_second)]
        } else {
            // `0x2ed5e37`: `1` (Initial) for cross, `4` (InitialCapped) for isolated.
            let requirement = if is_isolated {
                MarginRequirement::InitialCapped
            } else {
                MarginRequirement::Initial
            };
            let cross_avail = cross_available_margin(house, account, user, requirement)?;
            let excess = |debit: u64| {
                if cross_avail > debit {
                    (cross_avail - debit) as f64 / USD
                } else {
                    0.0
                }
            };
            [excess(side_margins[0]), excess(side_margins[1])]
        };

        let sz_scale = POWERS[usize::from(sz_decimals)];
        let px_scale = POWERS[usize::from(6 - sz_decimals)];
        let active_leverage = if is_isolated {
            ActiveLeverage::Isolated {
                value: leverage,
                raw_usd: wire_amount(raw_usd as f64 / USD),
            }
        } else {
            ActiveLeverage::Cross { value: leverage }
        };
        let snapshot = ActiveAssetDataSnapshot {
            leverage: active_leverage,
            max_trade_szs: [
                wire_amount(buy_sz as f64 / sz_scale),
                wire_amount(sell_sz as f64 / sz_scale),
            ],
            available_to_trade: [
                wire_amount(available_to_trade[0]),
                wire_amount(available_to_trade[1]),
            ],
            mark_px: wire_amount(mark_px as f64 / px_scale),
        };
        Ok(snapshot.to_json(&user, &market_name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leverage::Choice;
    use crate::perp_ledger::PerpMarket;
    use crate::trades::{Held, TradeTerms, Trading};
    use node115_base::bucket_guard::BucketGuard;

    fn sample_trading() -> Trading {
        let terms = TradeTerms {
            fee_rates: [0.0, 0.0],
            quote_price: 1.0,
            fee_shares: Vec::new(),
            fee_remainder: [0xee; 20],
            max_withdraw_leverage: 10,
        };
        let guard = BucketGuard { bucket_millis: 60_000, last_bucket: 0 };
        Trading::new(terms, guard, guard)
    }

    fn ledger_with_market(name: &str, sz_decimals: u8, margin_table: u32, mark_px: u64) -> PerpLedger {
        let mut perps = PerpLedger::default();
        perps.markets.push(PerpMarket {
            name: name.into(),
            sz_decimals,
            margin_table,
            oracle_px: mark_px,
            mark_px,
        });
        perps
    }

    /// The cases about Main of `RE-012-i11361-active-asset-data`. #115 panics where the reply is `panic`.
    #[test]
    fn replies_about_main_are_those_of_node115() {
        use clearinghouse::leverage_aggregate::User;
        use serde_json::Value;
        const TEXT: &str =
            include_str!("../../../../research/work-items/RE-012-i11361-active-asset-data/vectors.json");
        let vectors: Value = serde_json::from_str(TEXT).unwrap();
        let cases = vectors["main"].as_array().unwrap();
        let word = |value: &Value| value.as_u64().unwrap();
        let mut wrong = Vec::new();
        for (number, pair) in cases.iter().enumerate() {
            let (case, want) = (&pair[0], pair[1].as_str().unwrap());
            let hex = case["user"].as_str().unwrap();
            let user = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
            let mut perps = PerpLedger::default();
            for market in case["markets"].as_array().unwrap() {
                perps.markets.push(PerpMarket {
                    name: market[0].as_str().unwrap().into(),
                    margin_table: word(&market[1]) as u32,
                    sz_decimals: word(&market[2]) as u8,
                    oracle_px: 1,
                    mark_px: word(&market[3]),
                });
            }
            for (id, tiers) in case["tables"].as_object().unwrap() {
                let tier = |t: &Value| TradeTier {
                    margin: MarginTier {
                        lower_bound: word(&t[0]),
                        max_leverage: word(&t[1]) as u8,
                        maintenance_deduction: word(&t[2]),
                    },
                    cap: t[3].as_u64(),
                };
                perps.margin_tables.insert(id.parse().unwrap(), tiers.as_array().unwrap().iter().map(tier).collect());
            }
            let mut trading = sample_trading();
            trading.terms.max_withdraw_leverage = word(&case["max_leverage"]) as u8;
            if let Some(balance) = case["balance"].as_i64() {
                perps.balances.insert(user, balance);
            }
            for (asset, p) in case["positions"].as_object().unwrap() {
                let asset: u32 = asset.parse().unwrap();
                let (leverage, margin_table) = (word(&p["leverage"]) as u32, word(&p["table"]) as u32);
                let choice = Choice { is_cross: word(&p["isolated"]) == 0, leverage, margin_table };
                perps.leverages.insert((user, asset.into()), choice);
                let (size, isolated_balance) = (p["size"].as_i64().unwrap(), p["raw"].as_i64().unwrap());
                if size != 0 {
                    trading.hold(user, asset, Held { size, isolated_balance, funding: [0; 3], entry_value: 0 });
                }
            }
            if let Some(orders) = case["orders"].as_array() {
                let mut state = User { assets: Default::default(), aggregate: word(&orders[0]) };
                for (asset, row) in orders[1].as_object().unwrap() {
                    let row = Row {
                        price: word(&row[0]),
                        side_values: [word(&row[1]), word(&row[2])],
                        side_quantities: [word(&row[3]), word(&row[4])],
                        size: row[5].as_i64().unwrap(),
                        leverage: word(&row[6]) as u32,
                    };
                    state.assets.insert(asset.parse().unwrap(), row);
                }
                perps.order_margin().insert(user, state);
            }
            perps.trading = Some(trading);
            let ours = json(&perps, user, case["coin"].as_str().unwrap());
            if ours.as_deref().unwrap_or("panic") != want {
                wrong.push(format!("{number} {case}\n  #115 {want}\n  ours {ours:?}"));
            }
        }
        assert!(wrong.is_empty(), "{} of {} differ\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }

    #[test]
    fn default_leverage_clamps_builtin_table_at_20x() {
        let user = [0x11; 20];
        let mut perps = ledger_with_market("BTC", 2, 40, 20_000);
        perps.balances.insert(user, 50_000_000);
        let reply = json(&perps, user, "BTC").unwrap();
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
        // Built-in table 40x clamps default leverage to 20x (0x420aee4).
        assert_eq!(v["leverage"], serde_json::json!({"type": "cross", "value": 20}));
        // mark_px = 20_000 / 10^(6-2) = 2.0 USD; 50 USD * 20x / 2.0 USD = 500.0 units.
        assert_eq!(v["markPx"], "2.0");
        assert_eq!(v["maxTradeSzs"], serde_json::json!(["500.0", "500.0"]));
        assert_eq!(v["availableToTrade"], serde_json::json!(["50.0", "50.0"]));
    }

    #[test]
    fn zero_and_sentinel_addresses_mask_stored_balances_and_leverage() {
        let mut perps = ledger_with_market("ETH", 2, 10, 10_000);
        for masked in [ZERO_USER, SENTINEL_USER] {
            perps.balances.insert(masked, 100_000_000);
            perps.leverages.insert(
                (masked, 0),
                Choice { is_cross: false, leverage: 3, margin_table: 10 },
            );
            let reply = json(&perps, masked, "ETH").unwrap();
            let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(v["user"], crate::engine::format_hex_20(&masked));
            assert_eq!(v["leverage"], serde_json::json!({"type": "cross", "value": 10}));
            assert_eq!(v["maxTradeSzs"], serde_json::json!(["0.0", "0.0"]));
            assert_eq!(v["availableToTrade"], serde_json::json!(["0.0", "0.0"]));
        }
    }

    #[test]
    fn open_position_and_underwater_closing_floor() {
        let user = [0x22; 20];
        let mut perps = ledger_with_market("SOL", 2, 10, 10_000);
        perps.balances.insert(user, 0);
        perps.leverages.insert(
            (user, 0),
            Choice { is_cross: true, leverage: 10, margin_table: 10 },
        );
        let mut trading = sample_trading();
        // Long 150 lots (1.50 SOL) at mark 1.0 USD with 0 cross cash -> $1.50 equity, $0.15 margin.
        trading.hold(
            user,
            0,
            Held { size: 150, isolated_balance: 0, funding: [0; 3], entry_value: 1_500_000 },
        );
        perps.trading = Some(trading);

        let reply = json(&perps, user, "SOL").unwrap();
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(v["maxTradeSzs"], serde_json::json!(["13.5", "16.5"]));
        assert_eq!(v["availableToTrade"], serde_json::json!(["1.35", "1.65"]));

        // Underwater cross balance (-$1.60 cash + $1.50 ntli = -$0.10 equity < 0):
        // perp_trade_limits returns 0 on both sides, while 0x2ef3f00's closing floor
        // preserves the full closing size (1.5 SOL) on the Ask side.
        perps.balances.insert(user, -1_600_000);
        let underwater = json(&perps, user, "SOL").unwrap();
        let uv: serde_json::Value = serde_json::from_str(&underwater).unwrap();
        assert_eq!(uv["maxTradeSzs"], serde_json::json!(["0.0", "1.5"]));
        assert_eq!(uv["availableToTrade"], serde_json::json!(["0.0", "0.15"]));
    }

    #[test]
    fn custom_tier_cap_clamps_max_trade_sz_but_keeps_available_to_trade() {
        let user = [0x33; 20];
        let mut perps = ledger_with_market("DOGE", 2, 50, 10_000);
        perps.margin_tables.insert(
            50,
            vec![TradeTier {
                margin: MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 },
                cap: Some(50_000_000), // 50 USD notional cap = 50.0 units at 1.0 USD
            }],
        );
        perps.balances.insert(user, 20_000_000); // 20 USD * 10x = 200 USD buying power
        let reply = json(&perps, user, "DOGE").unwrap();
        let v: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(v["maxTradeSzs"], serde_json::json!(["50.0", "50.0"]));
        assert_eq!(v["availableToTrade"], serde_json::json!(["20.0", "20.0"]));
    }

    #[test]
    fn rejects_invalid_market_or_coin_inputs() {
        let user = [0x44; 20];
        let perps = ledger_with_market("BTC", 2, 10, 10_000);
        assert!(json(&perps, user, "ETH").is_err());
        assert!(json(&perps, user, "xyz:BTC").is_err());

        let zero_mark = ledger_with_market("BTC", 2, 10, 0);
        assert!(json(&zero_mark, user, "BTC").is_err());

        let bad_decimals = ledger_with_market("BTC", 7, 10, 10_000);
        assert!(json(&bad_decimals, user, "BTC").is_err());

        let table_zero = ledger_with_market("BTC", 2, 0, 10_000);
        assert!(json(&table_zero, user, "BTC").is_err());

        let missing_custom = ledger_with_market("BTC", 2, 50, 10_000);
        assert!(json(&missing_custom, user, "BTC").is_err());

        // #115 `0x2975edb`: coin length > 100 fails closed even when listed in `markets`.
        let exact_100 = "D".repeat(100);
        let over_100 = "C".repeat(101);
        let mut long_coins = ledger_with_market(&exact_100, 2, 10, 10_000);
        long_coins.markets.push(PerpMarket {
            name: over_100.clone(),
            sz_decimals: 2,
            margin_table: 10,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        assert!(json(&long_coins, user, &exact_100).is_ok());
        assert!(json(&long_coins, user, &over_100).is_err());

        // Cross position on another market with `mark_px > i64::MAX` fails closed.
        let mut overflow_other = ledger_with_market("BTC", 2, 10, 10_000);
        overflow_other.markets.push(PerpMarket {
            name: "ETH".into(),
            sz_decimals: 2,
            margin_table: 10,
            oracle_px: 10_000,
            mark_px: u64::MAX,
        });
        overflow_other.leverages.insert(
            (user, 1),
            Choice { is_cross: true, leverage: 10, margin_table: 10 },
        );
        let mut trading = sample_trading();
        trading.hold(
            user,
            1,
            Held { size: 100, isolated_balance: 0, funding: [0; 3], entry_value: 1_000_000 },
        );
        overflow_other.trading = Some(trading);
        assert!(json(&overflow_other, user, "BTC").is_err());
        assert!(json(&overflow_other, [0x55; 20], "BTC").is_ok());
    }
}
