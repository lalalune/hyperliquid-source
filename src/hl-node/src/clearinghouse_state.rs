//! The reply to `clearinghouseState`, as node #115 makes it at `0x2b91f90`.
//!
//! Evidence: `research/work-items/RE-012-i3929-clearinghouse-state-reply`.

use std::collections::BTreeMap;

use action_wire::Address;
use clearinghouse::margin_user_state::{
    BUILTIN_MARGIN_TABLE_ID_LIMIT, MarginRequirement, MarginTable, MarginTableStore, MarginTier,
    PositionMarginInput, PositionMarginSummary, position_margin_summary,
};
use info_api::position::{
    RiskCandidateRow, RowInput, ScanInputs, position_margin, project_position_values, scan_position,
};
use node115_quantity_source as quantity_source;
use serde::Serialize;

use crate::leverage::Choice;
use crate::perp_ledger::{PerpLedger, PerpMarket};
use crate::spot_state::decimal;
use crate::trades::Held;

const USD: f64 = 1e6;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    margin_summary: Summary,
    cross_margin_summary: Summary,
    cross_maintenance_margin_used: String,
    withdrawable: String,
    asset_positions: Vec<AssetPosition>,
    time: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    account_value: String,
    total_ntl_pos: String,
    total_raw_usd: String,
    total_margin_used: String,
}

#[derive(Serialize)]
struct AssetPosition {
    r#type: &'static str,
    position: Position,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Position {
    coin: String,
    szi: String,
    leverage: Leverage,
    entry_px: Option<String>,
    position_value: String,
    unrealized_pnl: String,
    return_on_equity: String,
    liquidation_px: Option<String>,
    margin_used: String,
    max_leverage: u8,
    cum_funding: CumFunding,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Leverage {
    r#type: &'static str,
    value: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_usd: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CumFunding {
    all_time: String,
    since_open: String,
    since_change: String,
}

/// The words that `0x3beb980` returns.
#[derive(Clone, Copy)]
struct Totals {
    value: i64,
    margin: u64,
    notional: u64,
    raw: i64,
}

impl Totals {
    /// #115 reports an overflow and goes on with the largest value.
    fn new<'a>(
        cash: i64,
        rows: impl Iterator<Item = &'a Row<'a>>,
        requirement: MarginRequirement,
        tables: &MarginTableStore,
    ) -> Result<Self, String> {
        let mut sum = Self { value: cash, margin: 0, notional: 0, raw: cash };
        for row in rows {
            let (value, margin, notional, raw) = match row.summary(requirement, tables)? {
                PositionMarginSummary::Cross { ntli, margin_required, ntl } => (ntli, margin_required, ntl, 0),
                PositionMarginSummary::Isolated { account_value, margin_used, ntl, raw_usd, .. } => {
                    (account_value, margin_used as u64, ntl, raw_usd)
                }
            };
            sum.value = sum.value.saturating_add(value);
            sum.margin = sum.margin.saturating_add(margin);
            sum.notional = sum.notional.saturating_add(notional);
            sum.raw = sum.raw.saturating_add(raw);
        }
        Ok(sum)
    }

    fn summary(self) -> Summary {
        Summary {
            account_value: usd(self.value as f64),
            total_ntl_pos: usd(self.notional as f64),
            total_raw_usd: usd(self.raw as f64),
            total_margin_used: usd(self.margin as f64),
        }
    }
}

fn usd(units: f64) -> String {
    decimal(units / USD)
}

/// A position of the account with what its market and leverage say.
struct Row<'a> {
    asset: u64,
    market: &'a PerpMarket,
    held: Held,
    choice: Choice,
}

impl Row<'_> {
    fn mark(&self) -> Result<i64, String> {
        self.market.mark_px.try_into().map_err(|_| "a mark price out of range".into())
    }

    /// `0x448b800`.
    fn summary(
        &self,
        requirement: MarginRequirement,
        tables: &MarginTableStore,
    ) -> Result<PositionMarginSummary, String> {
        let input = PositionMarginInput {
            is_isolated: !self.choice.is_cross,
            leverage: self.choice.leverage,
            raw_usd: self.held.isolated_balance,
            szi: self.held.size,
            margin_table_id: self.choice.margin_table,
        };
        // The last limit belongs to another requirement.
        position_margin_summary(&input, self.mark()?, requirement, u8::MAX, tables).map_err(|e| format!("{e:?}"))
    }

    /// `0x2c7fd80`. `available` is what the account, or the isolated position,
    /// has above its maintenance margin.
    fn position(&self, ledger: &PerpLedger, available: i64) -> Result<Position, String> {
        let Self { market, held, choice, .. } = self;
        let values = project_position_values(held.size, market.mark_px, held.entry_value, market.sz_decimals)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("a position of size 0")?;
        let input = RowInput {
            size: held.size,
            mark: market.mark_px,
            entry: held.entry_value,
            isolated: !choice.is_cross,
            leverage: choice.leverage,
            raw_usd: held.isolated_balance,
        };
        let row = input.values().ok_or("a leverage of zero")?.map_err(|e| format!("{e:?}"))?;

        // Built-in IDs (`1..50`) resolve to a single tier with
        // `max_leverage = id` regardless of the custom map (`0x3c43150`, as
        // `MarginTableStore::resolve` and `active_asset_data` already do);
        // only custom IDs are read from the stored tables.
        let tiers: BTreeMap<u64, _> = if (1..BUILTIN_MARGIN_TABLE_ID_LIMIT).contains(&choice.margin_table) {
            let tier = MarginTier {
                lower_bound: 0,
                max_leverage: choice.margin_table as u8,
                maintenance_deduction: 0,
            };
            [(0, tier)].into()
        } else {
            let tiers = ledger.margin_tables.get(&choice.margin_table).ok_or("a margin table is not stored")?;
            tiers.iter().map(|tier| (tier.margin.lower_bound, tier.margin)).collect()
        };
        let leverages = tiers.iter().map(|(&lower, tier)| (lower, tier.max_leverage)).collect();
        let ends = tiers.keys().skip(1).map(|&lower| Some(lower)).chain([None]);
        let rows: Vec<_> = tiers
            .iter()
            .zip(ends)
            .map(|((&lower, tier), end)| RiskCandidateRow {
                tag: end.is_some().into(),
                upper: end.unwrap_or_default(),
                word_10: tier.maintenance_deduction as i64,
                byte_18: tier.max_leverage,
                lower,
            })
            .collect();
        let notional = self.mark()?.checked_mul(held.size).ok_or("a position value out of range")?;
        let inputs = ScanInputs {
            helper_result: available,
            // `0x2c65980` gives 0 for an account without a class of its own.
            incoming_r8: 0,
            adjustment: position_margin(&rows, notional).map_err(|e| format!("{e:?}"))?.amount,
            held: notional,
            quantity: held.size,
        };
        let mut asset = [0; 32];
        asset[0x1d] = market.sz_decimals;
        let liquidation = scan_position(&rows, inputs, 0, 0, &[asset]).map_err(|e| format!("{e:?}"))?;

        let [all_time, since_open, since_change] = held.funding.map(|units| usd(units as f64));
        Ok(Position {
            coin: market.name.clone(),
            szi: decimal(values.signed_size),
            leverage: Leverage {
                r#type: if choice.is_cross { "cross" } else { "isolated" },
                value: choice.leverage,
                raw_usd: (!choice.is_cross).then(|| usd(held.isolated_balance as f64)),
            },
            entry_px: values.entry_price.map(decimal),
            position_value: decimal(values.position_value),
            unrealized_pnl: decimal(values.unrealized_pnl),
            return_on_equity: decimal(row.return_on_equity),
            liquidation_px: liquidation.map(decimal),
            margin_used: decimal(row.margin_used),
            max_leverage: input.max_leverage(&leverages),
            cum_funding: CumFunding { all_time, since_open, since_change },
        })
    }
}

/// #115 takes the mark price of each record that `counts`, also of one with size 0, which can be no more than a
/// chosen leverage here. It stops at a price beyond 63 bits (`0x448b810`).
fn check_marks(ledger: &PerpLedger, user: &Address, counts: impl Fn(&Choice) -> bool) -> Result<(), String> {
    let records = ledger.leverages.range((*user, 0)..=(*user, u64::MAX)).filter(|(_, choice)| counts(choice));
    let mut marks = records.filter_map(|((_, asset), _)| ledger.markets.get(*asset as usize)).map(|market| market.mark_px);
    if marks.any(|mark| i64::try_from(mark).is_err()) { Err("a mark price out of range".into()) } else { Ok(()) }
}

/// What the account can withdraw, at `0x446bdd0`. Isolated positions do not count.
fn withdrawable(ledger: &PerpLedger, user: &Address, cash: i64, rows: &[Row]) -> Result<u64, String> {
    check_marks(ledger, user, |choice| choice.is_cross)?;
    let position = |row: &Row| quantity_source::Position {
        key: row.asset,
        tag: (!row.choice.is_cross).into(),
        divisor: row.choice.leverage,
        size: row.held.size,
    };
    let account = quantity_source::Account { base: cash, positions: rows.iter().map(position).collect() };
    let marks = ledger.markets.iter().map(|market| market.mark_px.try_into().unwrap_or(0));
    let context = quantity_source::Context {
        accounts: [(*user, account)].into(),
        reserves: [(*user, ledger.reserved_margin(user))].into(),
        oracles: marks.collect(),
        // Only positions need it, and they need the terms of trades.
        cap: ledger.trading.as_ref().map_or(u8::MAX, |trading| trading.terms.max_withdraw_leverage),
    };
    quantity_source::quantity(&context, *user).map_err(|e| format!("{e:?}"))
}

/// The balance and the positions of `user`.
fn holdings<'a>(ledger: &'a PerpLedger, user: &Address) -> Result<(i64, Vec<Row<'a>>), String> {
    let cash = ledger.balances.get(user).copied().unwrap_or(0);
    let held = ledger.trading.iter().flat_map(|trading| trading.positions_of(user));
    let rows = held
        .map(|(asset, held)| {
            let market = ledger.markets.get(asset as usize).ok_or("a position without a market")?;
            let choice = ledger.leverage(user, asset as u32).ok_or("a position without a leverage")?;
            Ok(Row { asset, market, held, choice })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((cash, rows))
}

/// `0x446bdd0` for one account of the first DEX.
pub(crate) fn withdrawable_of(ledger: &PerpLedger, user: &Address) -> Result<u64, String> {
    let (cash, rows) = holdings(ledger, user)?;
    withdrawable(ledger, user, cash, &rows)
}

/// Value, margin, notional and raw USD over all positions of an account of the first DEX, as `0x3beb980` returns
/// them to `0x2b92000` and to the precompile `0x080f` (`0x38e3184`).
pub(crate) fn initial_totals(ledger: &PerpLedger, user: &Address) -> Result<(i64, u64, u64, i64), String> {
    check_marks(ledger, user, |_| true)?;
    let (cash, rows) = holdings(ledger, user)?;
    // The margin of the leverage needs no margin table.
    let totals = Totals::new(cash, rows.iter(), MarginRequirement::Initial, &MarginTableStore::new())?;
    Ok((totals.value, totals.margin, totals.notional, totals.raw))
}

/// An account that does not exist is answered like an empty one (`0x2b91fba`).
/// Values that #115 would stop at, and state that is not stored, are an error.
pub fn json(ledger: &PerpLedger, user: &Address, dex: &str, time_ms: u64) -> Result<String, String> {
    // The first DEX has no name. No other one exists here.
    if !dex.is_empty() {
        return Err("unknown dex".into());
    }
    check_marks(ledger, user, |_| true)?;
    let (cash, rows) = holdings(ledger, user)?;

    let mut tables = MarginTableStore::new();
    for (&id, tiers) in &ledger.margin_tables {
        // A table without tiers only matters to an account that needs its
        // maintenance margin, where #115 stops (`0x38b55e4`).
        let table = if tiers.is_empty() {
            Ok(MarginTable::default())
        } else {
            MarginTable::from_tiers(tiers.iter().map(|tier| tier.margin))
        };
        tables.insert_custom(id, table.map_err(|e| format!("{e:?}"))?);
    }
    let cross = || rows.iter().filter(|row| row.choice.is_cross);
    let all = Totals::new(cash, rows.iter(), MarginRequirement::Initial, &tables)?;
    let margin = Totals::new(cash, cross(), MarginRequirement::Initial, &tables)?;
    let maintenance = Totals::new(cash, cross(), MarginRequirement::Maintenance, &tables)?;

    let mut asset_positions = Vec::new();
    for row in rows.iter().filter(|row| row.held.size != 0) {
        // `0x3beb700`.
        let (value, required) = match row.summary(MarginRequirement::Maintenance, &tables)? {
            PositionMarginSummary::Cross { .. } => (maintenance.value, maintenance.margin),
            PositionMarginSummary::Isolated { account_value, margin_required, .. } => (account_value, margin_required),
        };
        let required = required.try_into().map_err(|_| "a margin out of range")?;
        let position = row.position(ledger, value.saturating_sub(required))?;
        asset_positions.push(AssetPosition { r#type: "oneWay", position });
    }
    let reply = Reply {
        margin_summary: all.summary(),
        cross_margin_summary: margin.summary(),
        cross_maintenance_margin_used: usd(maintenance.margin as f64),
        withdrawable: usd(withdrawable(ledger, user, cash, &rows)? as f64),
        asset_positions,
        time: time_ms,
    };
    serde_json::to_string(&reply).map_err(|e| e.to_string())
}

/// The reply for a DEX without accounts. `0x2b91f90` then reads the empty record at `0x64fda80`.
pub fn empty_json(time_ms: u64) -> Result<String, String> {
    json(&PerpLedger::default(), &[0; 20], "", time_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::margin_user_state::MarginTier;
    use exchange::perp_trade_limits::TradeTier;
    use node115_base::bucket_guard::BucketGuard;

    use crate::trades::{TradeTerms, Trading};

    const A: Address = [1; 20];
    const B: Address = [2; 20];
    const TIME: u64 = 1_700_000_000_123;

    /// Two markets. The second gives less leverage from 100 USD on.
    fn ledger() -> PerpLedger {
        let mut perps = PerpLedger::default();
        let markets = [("A\"B", 2, 50, 10_500), ("XYZ", 0, 51, 2_500_000)];
        for (name, sz_decimals, margin_table, mark_px) in markets {
            let name = name.into();
            perps.markets.push(PerpMarket { name, sz_decimals, margin_table, oracle_px: 1, mark_px });
        }
        let tier = |(lower_bound, max_leverage, maintenance_deduction)| TradeTier {
            margin: MarginTier { lower_bound, max_leverage, maintenance_deduction },
            cap: None,
        };
        perps.margin_tables.insert(50, vec![tier((0, 10, 0))]);
        perps.margin_tables.insert(51, [(0, 20, 0), (100_000_000, 10, 2_500_000)].map(tier).into());
        let terms = TradeTerms {
            fee_rates: [0.0; 2],
            quote_price: 1.0,
            fee_shares: vec![],
            fee_remainder: [9; 20],
            max_withdraw_leverage: 5,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0)));
        perps
    }

    fn hold(perps: &mut PerpLedger, user: Address, asset: u32, is_cross: bool, leverage: u32, held: Held) {
        let margin_table = perps.markets[asset as usize].margin_table;
        perps.leverages.insert((user, asset.into()), Choice { is_cross, leverage, margin_table });
        perps.trading.as_mut().unwrap().hold(user, asset, held);
    }

    /// The expected values come from a separate calculation with exact fractions.
    /// There a liquidation price is where the equity is the maintenance margin.
    #[test]
    fn positions_are_answered_in_the_json_of_node_115() {
        let mut perps = ledger();
        perps.balances = [(A, 190_000_000), (B, 1_000_000)].into();
        perps.reserve(A, 3_000_000);
        perps.reserve(B, 250_000);
        let held = Held { size: 1_003, entry_value: 10_000_000, ..Held::default() };
        hold(&mut perps, A, 0, true, 7, held);
        let held = Held { size: -60, entry_value: 160_000_000, funding: [5_000_001, -2, 0], isolated_balance: 0 };
        hold(&mut perps, A, 1, true, 10, held);
        let held = Held { size: -3, entry_value: 70_000, funding: [0, 0, -1], isolated_balance: 0 };
        hold(&mut perps, B, 0, true, 3, held);
        let held = Held { size: 40, entry_value: 91_000_007, isolated_balance: -60_000_000, funding: [0; 3] };
        hold(&mut perps, B, 1, false, 3, held);
        let expected = concat!(
            r#"{"marginSummary":{"accountValue":"50.5315","totalNtlPos":"160.5315","totalRawUsd":"190.0","totalMarginUsed":"16.5045"},"#,
            r#""crossMarginSummary":{"accountValue":"50.5315","totalNtlPos":"160.5315","totalRawUsd":"190.0","totalMarginUsed":"16.5045"},"#,
            r#""crossMaintenanceMarginUsed":"5.526575","withdrawable":"15.4252","#,
            r#""assetPositions":[{"type":"oneWay","position":{"coin":"A\"B","szi":"10.03","leverage":{"type":"cross","value":7},"#,
            r#""entryPx":"0.997","positionValue":"10.5315","unrealizedPnl":"0.5315","returnOnEquity":"0.37205","liquidationPx":null,"#,
            r#""marginUsed":"1.5045","maxLeverage":10,"cumFunding":{"allTime":"0.0","sinceOpen":"0.0","sinceChange":"0.0"}}},"#,
            r#"{"type":"oneWay","position":{"coin":"XYZ","szi":"-60.0","leverage":{"type":"cross","value":10},"#,
            r#""entryPx":"2.666666","positionValue":"150.0","unrealizedPnl":"10.0","returnOnEquity":"0.625","liquidationPx":"3.2143638889","#,
            r#""marginUsed":"15.0","maxLeverage":10,"cumFunding":{"allTime":"5.000001","sinceOpen":"-0.000002","sinceChange":"0.0"}}}],"#,
            r#""time":1700000000123}"#,
        );
        assert_eq!(json(&perps, &A, "", TIME).unwrap(), expected);
        let expected = concat!(
            r#"{"marginSummary":{"accountValue":"40.9685","totalNtlPos":"100.0315","totalRawUsd":"-59.0","totalMarginUsed":"40.0105"},"#,
            r#""crossMarginSummary":{"accountValue":"0.9685","totalNtlPos":"0.0315","totalRawUsd":"1.0","totalMarginUsed":"0.0105"},"#,
            r#""crossMaintenanceMarginUsed":"0.001575","withdrawable":"0.708","#,
            r#""assetPositions":[{"type":"oneWay","position":{"coin":"A\"B","szi":"-0.03","leverage":{"type":"cross","value":3},"#,
            r#""entryPx":"2.3333","positionValue":"0.0315","unrealizedPnl":"0.0385","returnOnEquity":"1.65","liquidationPx":"31.746031746","#,
            r#""marginUsed":"0.0105","maxLeverage":10,"cumFunding":{"allTime":"0.0","sinceOpen":"0.0","sinceChange":"-0.000001"}}},"#,
            r#"{"type":"oneWay","position":{"coin":"XYZ","szi":"40.0","leverage":{"type":"isolated","value":3,"rawUsd":"-60.0"},"#,
            r#""entryPx":"2.275","positionValue":"100.0","unrealizedPnl":"8.999993","returnOnEquity":"0.2967030431","liquidationPx":"1.5384615385","#,
            r#""marginUsed":"40.0","maxLeverage":10,"cumFunding":{"allTime":"0.0","sinceOpen":"0.0","sinceChange":"0.0"}}}],"#,
            r#""time":1700000000123}"#,
        );
        assert_eq!(json(&perps, &B, "", TIME).unwrap(), expected);
    }

    #[test]
    fn a_position_on_a_builtin_margin_table_is_answered() {
        // Built-in table IDs (1..50) are not stored in `margin_tables`;
        // the position row must still resolve its single tier.
        let mut perps = ledger();
        perps.markets[0].margin_table = 10;
        perps.margin_tables.remove(&50);
        perps.balances.insert(A, 10_000_000);
        let held = Held { size: 100, entry_value: 1_000_000, ..Held::default() };
        hold(&mut perps, A, 0, true, 5, held);
        let reply = json(&perps, &A, "", TIME).unwrap();
        assert!(reply.contains(r#""marginSummary":{"accountValue":"11.05","totalNtlPos":"1.05","totalRawUsd":"10.0","totalMarginUsed":"0.21"}"#), "{reply}");
        assert!(reply.contains(r#""crossMaintenanceMarginUsed":"0.0525""#), "{reply}");
        assert!(reply.contains(r#""coin":"A\"B","szi":"1.0","leverage":{"type":"cross","value":5}"#), "{reply}");
        assert!(reply.contains(r#""maxLeverage":10"#), "{reply}");
    }

    #[test]
    fn a_position_on_a_table_without_tiers_is_an_error() {
        // #115 stops at `margin_table.rs:145:105` for the maintenance margin
        // of a table without tiers: a custom one, or the built-in 0.
        for id in [52, 0] {
            let mut perps = ledger();
            perps.markets[1].margin_table = id;
            perps.margin_tables.insert(52, vec![]);
            perps.balances.insert(A, 10_000_000);
            let held = Held { size: 4, entry_value: 9_000_000, ..Held::default() };
            hold(&mut perps, A, 1, true, 3, held);
            assert!(json(&perps, &A, "", TIME).is_err(), "{id}");
            // Other accounts do not need that table.
            assert!(json(&perps, &B, "", TIME).is_ok(), "{id}");
        }
    }

    #[test]
    fn an_account_without_positions_has_its_cash() {
        let mut perps = ledger();
        perps.balances.insert(A, -5);
        // A closed position is not listed.
        hold(&mut perps, A, 1, true, 3, Held { funding: [7; 3], ..Held::default() });
        let summary = |cash: &str| {
            format!(r#"{{"accountValue":"{cash}","totalNtlPos":"0.0","totalRawUsd":"{cash}","totalMarginUsed":"0.0"}}"#)
        };
        for (user, cash) in [(A, "-0.000005"), (B, "0.0")] {
            let summary = summary(cash);
            let expected = format!(
                r#"{{"marginSummary":{summary},"crossMarginSummary":{summary},"crossMaintenanceMarginUsed":"0.0","withdrawable":"0.0","assetPositions":[],"time":{TIME}}}"#
            );
            assert_eq!(json(&perps, &user, "", TIME).unwrap(), expected);
        }
        assert_eq!(json(&perps, &A, "ABC", TIME), Err("unknown dex".into()));
    }

    #[test]
    fn what_the_target_stops_at_is_an_error() {
        let mut perps = ledger();
        hold(&mut perps, A, 1, true, 3, Held { size: 4, entry_value: 5, ..Held::default() });
        assert!(json(&perps, &A, "", TIME).is_ok());
        for mark_px in [u64::MAX, 1 << 62] {
            perps.markets[1].mark_px = mark_px;
            assert!(json(&perps, &A, "", TIME).is_err());
        }
        perps.markets[1].mark_px = 1;
        // A chosen leverage without a position is a record of size 0 there. `marginSummary` takes its price as well.
        for is_cross in [true, false] {
            perps.leverages.insert((B, 0), Choice { is_cross, leverage: 3, margin_table: 50 });
            for (mark_px, answered) in [(i64::MAX as u64, true), (1 << 63, false)] {
                perps.markets[0].mark_px = mark_px;
                assert_eq!(json(&perps, &B, "", TIME).is_ok(), answered, "{is_cross} {mark_px}");
                assert!(json(&perps, &A, "", TIME).is_ok(), "{is_cross} {mark_px}");
            }
        }
        perps.margin_tables.remove(&51);
        assert!(json(&perps, &A, "", TIME).is_err());
    }
}
