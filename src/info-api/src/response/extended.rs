//! Node #115 ABCI response structures and JSON serializers for the 32 remaining
//! `InfoRequestKind` variants, grounded directly in master `InfoResponse::serialize`
//! (`0x2f00c30..0x2f018b9`, 55-entry jump table `0x642598`) of Linux x86-64
//! `artifacts/node/115/hl-node`
//! (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::response::spot::{BalanceReply, EvmEscrowReply, SpotStateReply};

pub(super) fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // serde_json's ESCAPE table in #115 (slot 0x64e13d8, read by 0x2ecabd0)
            // names backspace and form feed. RE-015-i3921-info-reply-bytes-115.
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub(super) fn write_0x_addr(out: &mut String, addr: &[u8; 20]) {
    out.push_str("\"0x");
    for &b in addr {
        let _ = write!(out, "{b:02x}");
    }
    out.push('"');
}

fn write_0x_cloid(out: &mut String, cloid: &[u8; 16]) {
    out.push_str("\"0x");
    for &b in cloid {
        let _ = write!(out, "{b:02x}");
    }
    out.push('"');
}

pub(super) fn write_opt_0x_addr(out: &mut String, opt: Option<&[u8; 20]>) {
    match opt {
        Some(addr) => write_0x_addr(out, addr),
        None => out.push_str("null"),
    }
}

fn write_addr_set(out: &mut String, addrs: &std::collections::BTreeSet<[u8; 20]>) {
    out.push('[');
    for (i, addr) in addrs.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_0x_addr(out, addr);
    }
    out.push(']');
}

fn write_str_f64_pairs(out: &mut String, pairs: &[(String, f64)]) {
    out.push('[');
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        write_json_str(out, k);
        out.push_str(",\"");
        out.push_str(&super::wire_amount(*v));
        out.push_str("\"]");
    }
    out.push(']');
}

fn write_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_u64_set(out: &mut String, items: &std::collections::BTreeSet<u64>) {
    out.push('[');
    for (i, &v) in items.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "{v}");
    }
    out.push(']');
}

// ============================================================================
// 1. OutcomeMeta (`jt[6]`, `0x2efecb0` -> `0x2f16a00`)
// ============================================================================

// The comparisons at 0x2f16acf and 0x2f16cd7 skip only positive zero.
// Negative zero and tiny nonzero values survive even when formatted as "0.0".
fn write_outcome_fee(out: &mut String, key: &str, value: f64) {
    if value.to_bits() != 0 {
        let _ = write!(out, r#","{key}":"{}""#, super::wire_amount(value));
    }
}

/// Outcome specification row emitted by `0x2f16b80` (`0xa0` B).
///
/// `outcome` is `u64` (`0x2ebb830`), `sideSpecs` is a fixed 2-element array
/// (`0x2ebe140` -> `0x2f01c60`) of `{"name":...}` objects (`0x2f16640`),
/// `venue` (`Option<String>`) is omitted when `None`, and `deployerFeeScale`
/// is omitted only when its bits are `+0.0`.
#[derive(Clone, Debug, PartialEq)]
pub struct OutcomeSpecEntry {
    pub outcome: u64,
    pub name: String,
    pub description: String,
    pub side_specs: [OutcomeSideSpec; 2],
    pub quote_token: String,
    pub venue: Option<String>,
    pub deployer_fee_scale: f64,
}

impl OutcomeSpecEntry {
    pub fn write_json(&self, out: &mut String) {
        let _ = write!(out, r#"{{"outcome":{},"name":"#, self.outcome);
        write_json_str(out, &self.name);
        out.push_str(r#","description":"#);
        write_json_str(out, &self.description);
        out.push_str(r#","sideSpecs":[{"name":"#);
        write_json_str(out, &self.side_specs[0].name);
        out.push_str(r#"},{"name":"#);
        write_json_str(out, &self.side_specs[1].name);
        out.push_str(r#"}],"quoteToken":"#);
        write_json_str(out, &self.quote_token);
        if let Some(venue) = &self.venue {
            out.push_str(r#","venue":"#);
            write_json_str(out, venue);
        }
        write_outcome_fee(out, "deployerFeeScale", self.deployer_fee_scale);
        out.push('}');
    }
}

/// Question row emitted by `0x2f164a0` (`0x70` B).
///
/// `question` (`+0x30`) and `fallbackOutcome` (`+0x38`) are `u64` (`0x2ebb830`);
/// `namedOutcomes` (`+0x40`, thunk `0x2f19950` -> `0x2ec5f70`) and
/// `settledNamedOutcomes` (`+0x58`, `0x2ec5f70`) are `BTreeSet<u64>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeQuestionEntry {
    pub question: u64,
    pub name: String,
    pub description: String,
    pub fallback_outcome: u64,
    pub named_outcomes: std::collections::BTreeSet<u64>,
    pub settled_named_outcomes: std::collections::BTreeSet<u64>,
}

/// Outcome deployer sub-deployer permission tag (`#115` `0x2eded10`, jump table
/// `0x641f54`, tags `0..=4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutcomeSubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

impl OutcomeSubDeployerVariant {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::RegisterAndAssociateNamedOutcomeFromTemplate => {
                "registerAndAssociateNamedOutcomeFromTemplate"
            }
            Self::RegisterQuestionFromTemplate => "registerQuestionFromTemplate",
            Self::RegisterStandaloneOutcomeFromTemplate => {
                "registerStandaloneOutcomeFromTemplate"
            }
            Self::SettleOutcome => "settleOutcome",
            Self::SettleQuestion => "settleQuestion",
        }
    }
}

/// Deployer row emitted by `0x2f16170` (`0x50` B).
///
/// `deactivated` (`+0x4c`) is omitted when `false` (`0x2f161f9`). `subDeployers`
/// (`+0x18`, `0x2ec5180` -> `0x2ead7e0`) is `L1Map<OutcomeSubDeployerVariant, BTreeSet<[u8; 20]>>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeDeployerEntry {
    pub deployer: [u8; 20],
    pub venue: String,
    pub deactivated: bool,
    pub sub_deployers: Vec<(OutcomeSubDeployerVariant, std::collections::BTreeSet<[u8; 20]>)>,
}

/// Snapshot for `outcomeMeta` (`0x2f16a00`, `0x50` B inside `ArcInner<OutcomeMeta>` `0x60` B).
#[derive(Clone, Default, Debug, PartialEq)]
pub struct OutcomeMetaSnapshot {
    pub outcomes: Vec<OutcomeSpecEntry>,
    pub questions: Vec<OutcomeQuestionEntry>,
    pub deployers: Vec<OutcomeDeployerEntry>,
    pub fee_scale: f64,
}

impl OutcomeMetaSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"outcomes":["#);
        for (i, o) in self.outcomes.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            o.write_json(&mut out);
        }
        out.push_str(r#"],"questions":["#);
        for (i, q) in self.questions.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, r#"{{"question":{},"name":"#, q.question);
            write_json_str(&mut out, &q.name);
            out.push_str(r#","description":"#);
            write_json_str(&mut out, &q.description);
            let _ = write!(
                out,
                r#","fallbackOutcome":{},"namedOutcomes":"#,
                q.fallback_outcome
            );
            write_u64_set(&mut out, &q.named_outcomes);
            out.push_str(r#","settledNamedOutcomes":"#);
            write_u64_set(&mut out, &q.settled_named_outcomes);
            out.push('}');
        }
        out.push_str(r#"],"deployers":["#);
        for (i, d) in self.deployers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(r#"{"deployer":"#);
            write_0x_addr(&mut out, &d.deployer);
            out.push_str(r#","venue":"#);
            write_json_str(&mut out, &d.venue);
            if d.deactivated {
                out.push_str(r#","deactivated":true"#);
            }
            out.push_str(r#","subDeployers":["#);
            for (j, (variant, addrs)) in d.sub_deployers.iter().enumerate() {
                if j != 0 {
                    out.push(',');
                }
                out.push('[');
                write_json_str(&mut out, variant.as_wire_str());
                out.push(',');
                write_addr_set(&mut out, addrs);
                out.push(']');
            }
            out.push_str("]}");
        }
        out.push(']');
        write_outcome_fee(&mut out, "feeScale", self.fee_scale);
        out.push('}');
        out
    }
}

pub fn outcome_meta_json(meta: &OutcomeMetaSnapshot) -> String {
    meta.to_json()
}

// ============================================================================
// 2. OutcomeDeployerLimits (`jt[7]`, `0x2f170f0`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutcomeDeployerLimitsSnapshot {
    pub n_daily_outcomes_remaining: u64,
    pub n_active_outcomes_remaining: u64,
}

impl OutcomeDeployerLimitsSnapshot {
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"nDailyOutcomesRemaining":{},"nActiveOutcomesRemaining":{}}}"#,
            self.n_daily_outcomes_remaining, self.n_active_outcomes_remaining
        )
    }
}

// ============================================================================
// 3. ActiveAssetData (`jt[13]`, `0x2f13e00` + `0x2f061b0` Leverage)
// ============================================================================

/// Leverage enum matching `0x2f061b0` (`RE-011-i3921-info-api-json-serializers-wave1-115`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveLeverage {
    Cross { value: u32 },
    Isolated { value: u32, raw_usd: String },
}

impl Default for ActiveLeverage {
    fn default() -> Self {
        Self::Cross { value: 1 }
    }
}

impl ActiveLeverage {
    pub fn write_json(&self, out: &mut String) {
        match self {
            Self::Cross { value } => {
                let _ = write!(out, r#"{{"type":"cross","value":{value}}}"#);
            }
            Self::Isolated { value, raw_usd } => {
                let _ = write!(out, r#"{{"type":"isolated","value":{value},"rawUsd":"#);
                write_json_str(out, raw_usd);
                out.push('}');
            }
        }
    }
}

/// A resolved, finite position for the user-level clearinghouse reply.
/// The caller supplies the same display leverage used by activeAssetData.
#[derive(Clone, Debug, PartialEq)]
pub struct AssetPositionSnapshot {
    pub coin: String,
    pub values: crate::position::PositionValues,
    pub leverage: ActiveLeverage,
    pub return_on_equity: f64,
    pub liquidation_price: Option<f64>,
    pub margin_used: f64,
    pub max_leverage: u8,
    pub funding_all_time: f64,
    pub funding_since_open: f64,
    pub funding_since_change: f64,
}

// 0x2ec8ab0 walks the supplied vector in order. Its oneWay wrapper
// dispatches to 0x2f06b30, where both price options use 0x2ec4170.
fn asset_positions_json_inner(rows: &[AssetPositionSnapshot], skip_flat: bool) -> String {
    use super::wire_amount;
    use node115_replica_response_json::entry::write_quoted_text;

    let mut out = String::from("[");
    let mut coin = Vec::new();
    for row in rows {
        let v = row.values;
        // 0x2c7fd9d skips a flat position before projecting the size, whereas
        // the reply serializer 0x2ec8ab0 writes every row it is given verbatim.
        if skip_flat && v.signed_size == 0.0 {
            continue;
        }
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str(r#"{"type":"oneWay","position":{"coin":"#);
        coin.clear();
        write_quoted_text(&mut coin, &row.coin).expect("writing to a Vec");
        out.push_str(std::str::from_utf8(&coin).expect("escaped UTF-8"));
        let _ = write!(
            out,
            r#","szi":"{}","leverage":"#,
            wire_amount(v.signed_size)
        );
        row.leverage.write_json(&mut out);
        out.push_str(r#","entryPx":"#);
        write_opt_str(&mut out, v.entry_price.map(wire_amount).as_deref());
        let _ = write!(
            out,
            r#","positionValue":"{}","unrealizedPnl":"{}","returnOnEquity":"{}","liquidationPx":"#,
            wire_amount(v.position_value),
            wire_amount(v.unrealized_pnl),
            wire_amount(row.return_on_equity),
        );
        write_opt_str(&mut out, row.liquidation_price.map(wire_amount).as_deref());
        let _ = write!(
            out,
            r#","marginUsed":"{}","maxLeverage":{},"cumFunding":{{"allTime":"{}","sinceOpen":"{}","sinceChange":"{}"}}}}}}"#,
            wire_amount(row.margin_used),
            row.max_leverage,
            wire_amount(row.funding_all_time),
            wire_amount(row.funding_since_open),
            wire_amount(row.funding_since_change),
        );
    }
    out.push(']');
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveAssetDataSnapshot {
    pub leverage: ActiveLeverage,
    pub max_trade_szs: [String; 2],
    pub available_to_trade: [String; 2],
    pub mark_px: String,
}

impl Default for ActiveAssetDataSnapshot {
    fn default() -> Self {
        Self {
            leverage: ActiveLeverage::default(),
            max_trade_szs: ["0.0".to_string(), "0.0".to_string()],
            available_to_trade: ["0.0".to_string(), "0.0".to_string()],
            mark_px: "0.0".to_string(),
        }
    }
}

impl ActiveAssetDataSnapshot {
    pub fn to_json(&self, user: &[u8; 20], coin: &str) -> String {
        let mut out = String::from(r#"{"user":"#);
        write_0x_addr(&mut out, user);
        out.push_str(r#","coin":"#);
        write_json_str(&mut out, coin);
        out.push_str(r#","leverage":"#);
        self.leverage.write_json(&mut out);
        out.push_str(r#","maxTradeSzs":["#);
        write_json_str(&mut out, &self.max_trade_szs[0]);
        out.push(',');
        write_json_str(&mut out, &self.max_trade_szs[1]);
        out.push_str(r#"],"availableToTrade":["#);
        write_json_str(&mut out, &self.available_to_trade[0]);
        out.push(',');
        write_json_str(&mut out, &self.available_to_trade[1]);
        out.push_str(r#"],"markPx":"#);
        write_json_str(&mut out, &self.mark_px);
        out.push('}');
        out
    }
}

// ============================================================================
// 4. UserVaultEquities (`jt[16]`, `0x2ead5a0` -> `0x2ed8510`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserVaultEquityEntry {
    pub vault_address: [u8; 20],
    pub equity: String,
    pub locked_until_timestamp: u64,
}

pub fn user_vault_equities_json(rows: &[UserVaultEquityEntry]) -> String {
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"vaultAddress":"#);
        write_0x_addr(&mut out, &r.vault_address);
        out.push_str(r#","equity":"#);
        write_json_str(&mut out, &r.equity);
        let _ = write!(
            out,
            r#","lockedUntilTimestamp":{}}}"#,
            r.locked_until_timestamp
        );
    }
    out.push(']');
    out
}

// ============================================================================
// 5 & 6. SubAccounts (`jt[19]`, `0x2f135d0`) & SubAccounts2 (`jt[20]`, `0x2f13750`)
// ============================================================================

/// One margin summary of the `clearinghouseState` reply, as the #115 writer `0x2f13fb0`
/// writes it: four decimal strings in this order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarginSummaryReply {
    pub account_value: String,
    pub total_ntl_pos: String,
    pub total_raw_usd: String,
    pub total_margin_used: String,
}

/// The `clearinghouseState` reply of selector arm 8 (`0x2efa180` -> `0x2f13fb0`), which the
/// `subAccounts` and `subAccounts2` row writers nest through the same `0x2f13fb0`
/// (`0x2ec979a`, `0x2eaefc0`). Evidence: `RE-012-i11361-sub-accounts`,
/// `RE-012-i11361-sub-accounts2`, compared in `RE-015-i3921-sub-account-replies-115`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClearinghouseStateReply {
    pub margin_summary: MarginSummaryReply,
    pub cross_margin_summary: MarginSummaryReply,
    pub cross_maintenance_margin_used: String,
    pub withdrawable: String,
    pub asset_positions: Vec<AssetPositionSnapshot>,
    pub time: u64,
}

fn write_margin_summary(out: &mut String, m: &MarginSummaryReply) {
    out.push_str(r#"{"accountValue":"#);
    write_json_str(out, &m.account_value);
    out.push_str(r#","totalNtlPos":"#);
    write_json_str(out, &m.total_ntl_pos);
    out.push_str(r#","totalRawUsd":"#);
    write_json_str(out, &m.total_raw_usd);
    out.push_str(r#","totalMarginUsed":"#);
    write_json_str(out, &m.total_margin_used);
    out.push('}');
}

fn write_clearinghouse_state_inner(
    out: &mut String,
    ch: &ClearinghouseStateReply,
    skip_flat: bool,
) {
    out.push_str(r#"{"marginSummary":"#);
    write_margin_summary(out, &ch.margin_summary);
    out.push_str(r#","crossMarginSummary":"#);
    write_margin_summary(out, &ch.cross_margin_summary);
    out.push_str(r#","crossMaintenanceMarginUsed":"#);
    write_json_str(out, &ch.cross_maintenance_margin_used);
    out.push_str(r#","withdrawable":"#);
    write_json_str(out, &ch.withdrawable);
    out.push_str(r#","assetPositions":"#);
    out.push_str(&asset_positions_json_inner(&ch.asset_positions, skip_flat));
    let _ = write!(out, r#","time":{}}}"#, ch.time);
}

fn write_clearinghouse_state(out: &mut String, ch: &ClearinghouseStateReply) {
    write_clearinghouse_state_inner(out, ch, true);
}

/// `clearinghouseState` reply bytes (arm 8 order: `marginSummary`, `crossMarginSummary`,
/// `crossMaintenanceMarginUsed`, `withdrawable`, `assetPositions`, `time`), applying the
/// `0x2c7fd9d` flat-position (`szi == 0.0`) producer filter.
pub fn clearinghouse_state_json(ch: &ClearinghouseStateReply) -> String {
    let mut out = String::new();
    write_clearinghouse_state(&mut out, ch);
    out
}

/// Verbatim `#115` arm-8 reply serializer (`0x2f13fb0` -> `0x2ec8ab0` -> `0x2f06b30`):
/// emits every supplied `assetPositions` entry without dropping `szi == 0.0` rows.
pub fn clearinghouse_state_wire_json(ch: &ClearinghouseStateReply) -> String {
    let mut out = String::new();
    write_clearinghouse_state_inner(&mut out, ch, false);
    out
}

/// Wire-order representation of `#115` arm-9 `spotClearinghouseState` (`0x2efe550` ->
/// `0x2f0eb30`), preserving `L1Map<u64, f64>` iteration order (`0x2ec72d0` -> `0x2eac9e0`)
/// for both sorted `BTreeMap` and head-first `VecDeque` ring containers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotStateWireReply {
    pub portfolio_margin_enabled: bool,
    pub balances: Vec<BalanceReply>,
    pub evm_escrows: Vec<EvmEscrowReply>,
    pub portfolio_margin_ratio: Option<String>,
    pub token_to_portfolio_borrow_ratio: Option<Vec<(u64, String)>>,
    pub token_to_portfolio_supply_ratio: Option<Vec<(u64, String)>>,
    pub token_to_available_after_maintenance: Option<Vec<(u64, String)>>,
}

fn write_u64_str_pairs(out: &mut String, pairs: &[(u64, String)]) {
    out.push('[');
    for (i, (token, value)) in pairs.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "[{token},");
        write_json_str(out, value);
        out.push(']');
    }
    out.push(']');
}

/// Serialize `#115` arm-9 `spotClearinghouseState` (`0x2f0eb30`), retaining the caller's
/// `(u64, String)` order for each optional `L1Map<u64, f64>` (`0x2ec72d0` -> `0x2eac9e0`).
pub fn spot_clearinghouse_state_wire_json(state: &SpotStateWireReply) -> String {
    let mut out = String::from("{");
    if state.portfolio_margin_enabled {
        out.push_str(r#""portfolioMarginEnabled":true,"#);
    }
    out.push_str(r#""balances":["#);
    for (i, b) in state.balances.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"coin":"#);
        write_json_str(&mut out, &b.coin);
        if let Some(token) = b.token {
            let _ = write!(out, r#","token":{token}"#);
        }
        for (name, value) in [
            ("total", Some(b.total.as_str())),
            ("hold", Some(b.hold.as_str())),
            ("entryNtl", Some(b.entry_ntl.as_str())),
            ("spotHold", b.spot_hold.as_deref()),
            ("ltv", b.ltv.as_deref()),
            ("borrowed", b.borrowed.as_deref()),
            ("supplied", b.supplied.as_deref()),
        ] {
            if let Some(v) = value {
                let _ = write!(out, r#","{name}":"#);
                write_json_str(&mut out, v);
            }
        }
        out.push('}');
    }
    out.push(']');
    if !state.evm_escrows.is_empty() {
        out.push_str(r#","evmEscrows":["#);
        for (i, e) in state.evm_escrows.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(r#"{"coin":"#);
            write_json_str(&mut out, &e.coin);
            let _ = write!(out, r#","token":{},"total":"#, e.token);
            write_json_str(&mut out, &e.total);
            out.push('}');
        }
        out.push(']');
    }
    if let Some(ratio) = &state.portfolio_margin_ratio {
        out.push_str(r#","portfolioMarginRatio":"#);
        write_json_str(&mut out, ratio);
    }
    for (name, pairs) in [
        (
            "tokenToPortfolioBorrowRatio",
            state.token_to_portfolio_borrow_ratio.as_deref(),
        ),
        (
            "tokenToPortfolioSupplyRatio",
            state.token_to_portfolio_supply_ratio.as_deref(),
        ),
        (
            "tokenToAvailableAfterMaintenance",
            state.token_to_available_after_maintenance.as_deref(),
        ),
    ] {
        if let Some(pairs) = pairs {
            let _ = write!(out, r#","{name}":"#);
            write_u64_str_pairs(&mut out, pairs);
        }
    }
    out.push('}');
    out
}

/// One `subAccounts` row (writer `0x2f135d0`): `name` (+0xa8), `subAccountUser` (+0x130),
/// `master` (+0x144), the arm-8 `clearinghouseState` and the arm-9 `spotState` of the
/// sub-account (`0x2f16000` -> `0x2ebd2c0` -> `0x2f0eb30`).
#[derive(Clone, Debug, PartialEq)]
pub struct SubAccountEntry {
    pub name: String,
    pub sub_account_user: [u8; 20],
    pub master: [u8; 20],
    pub clearinghouse_state: ClearinghouseStateReply,
    pub spot_state: SpotStateReply,
}

fn write_sub_account_head(out: &mut String, name: &str, sub: &[u8; 20], master: &[u8; 20]) {
    out.push_str(r#"{"name":"#);
    write_json_str(out, name);
    out.push_str(r#","subAccountUser":"#);
    write_0x_addr(out, sub);
    out.push_str(r#","master":"#);
    write_0x_addr(out, master);
}

pub fn sub_accounts_json(rows: Option<&[SubAccountEntry]>) -> String {
    let Some(rows) = rows else {
        return "null".to_string();
    };
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_sub_account_head(&mut out, &r.name, &r.sub_account_user, &r.master);
        out.push_str(r#","clearinghouseState":"#);
        write_clearinghouse_state(&mut out, &r.clearinghouse_state);
        out.push_str(r#","spotState":"#);
        out.push_str(&r.spot_state.to_json());
        out.push('}');
    }
    out.push(']');
    out
}

/// The abstraction byte of a `subAccounts2` row (+0x108), named by the jump table
/// `0x641f40` of `0x2ede720`. The row writer `0x2f13750` omits the field when it is 0
/// (`0x2f13851`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SubAccountAbstraction {
    #[default]
    Default = 0,
    Disabled = 1,
    DexAbstraction = 2,
    PortfolioMargin = 3,
    UnifiedAccount = 4,
}

impl SubAccountAbstraction {
    pub fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Default,
            1 => Self::Disabled,
            2 => Self::DexAbstraction,
            3 => Self::PortfolioMargin,
            4 => Self::UnifiedAccount,
            _ => return None,
        })
    }

    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Disabled => "disabled",
            Self::DexAbstraction => "dexAbstraction",
            Self::PortfolioMargin => "portfolioMargin",
            Self::UnifiedAccount => "unifiedAccount",
        }
    }
}

/// One `subAccounts2` row (writer `0x2f13750`): `name` (+0xa8), `subAccountUser` (+0xe0),
/// `master` (+0xf4), `dexToClearinghouseState` as `[dex, clearinghouseState]` pairs in
/// stored order (+0xc0, `0x2ec1920` -> `0x2eaefc0`), `spotState` as `subAccounts` writes
/// it, then `abstraction` unless it is `Default`.
#[derive(Clone, Debug, PartialEq)]
pub struct SubAccount2Entry {
    pub name: String,
    pub sub_account_user: [u8; 20],
    pub master: [u8; 20],
    pub dex_to_clearinghouse_state: Vec<(String, ClearinghouseStateReply)>,
    pub spot_state: SpotStateReply,
    pub abstraction: SubAccountAbstraction,
}

pub fn sub_accounts2_json(rows: Option<&[SubAccount2Entry]>) -> String {
    let Some(rows) = rows else {
        return "null".to_string();
    };
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_sub_account_head(&mut out, &r.name, &r.sub_account_user, &r.master);
        out.push_str(r#","dexToClearinghouseState":["#);
        for (j, (dex, ch)) in r.dex_to_clearinghouse_state.iter().enumerate() {
            if j != 0 {
                out.push(',');
            }
            out.push('[');
            write_json_str(&mut out, dex);
            out.push(',');
            write_clearinghouse_state(&mut out, ch);
            out.push(']');
        }
        out.push_str(r#"],"spotState":"#);
        out.push_str(&r.spot_state.to_json());
        if r.abstraction != SubAccountAbstraction::Default {
            out.push_str(r#","abstraction":"#);
            write_json_str(&mut out, r.abstraction.wire_name());
        }
        out.push('}');
    }
    out.push(']');
    out
}

// 7. UserFees (`jt[21]`, `0x2ef9110` -> `0x2ed6f70` + `0x2ed7620` + `0x2ed7210` + `0x2ed73c0`)
// ============================================================================
//
// Layout and text from `RE-012-i11361-user-fees-reply`, which interpreted the #115 selector arm 21
// on five payloads: every key is always written (`0x2ed6f70` has no skip test); `trial`,
// `nextTrialAvailableTimestamp` and `stakingLink` are `null` when empty; `feeSchedule` carries
// `tiers` {`vip`, `mm`} and `stakingDiscountTiers`; `activeStakingDiscount` is always the object
// `{bpsOfMaxSupply, discount}`. Decimal fields hold the node's quoted f64 text; `date` holds
// chrono's `NaiveDate` text (`0x1628bc0`).

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DailyUserVlmEntry {
    pub date: String,
    pub user_cross: String,
    pub user_add: String,
    pub exchange: String,
}

/// `feeSchedule.tiers.vip` row (0x28 bytes in #115, writer `0x2ed6b50`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VipFeeTier {
    pub ntl_cutoff: String,
    pub cross: String,
    pub add: String,
    pub spot_cross: String,
    pub spot_add: String,
}

/// `feeSchedule.tiers.mm` row (0x10 bytes, writer `0x2ed6a30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MmFeeTier {
    pub maker_fraction_cutoff: String,
    pub add: String,
}

/// `stakingDiscountTiers` row and `activeStakingDiscount` (writer `0x2ed6910`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakingDiscountTier {
    pub bps_of_max_supply: String,
    pub discount: String,
}

impl Default for StakingDiscountTier {
    fn default() -> Self {
        Self {
            bps_of_max_supply: "0.0".to_string(),
            discount: "0.0".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeScheduleSnapshot {
    pub cross: String,
    pub add: String,
    pub spot_cross: String,
    pub spot_add: String,
    pub vip: Vec<VipFeeTier>,
    pub mm: Vec<MmFeeTier>,
    pub referral_discount: String,
    pub staking_discount_tiers: Vec<StakingDiscountTier>,
}

impl Default for FeeScheduleSnapshot {
    fn default() -> Self {
        Self {
            cross: "0.00045".to_string(),
            add: "0.00015".to_string(),
            spot_cross: "0.0007".to_string(),
            spot_add: "0.0004".to_string(),
            vip: Vec::new(),
            mm: Vec::new(),
            referral_discount: "0.04".to_string(),
            staking_discount_tiers: Vec::new(),
        }
    }
}

/// `trial` (writer `0x2ed6df0`): four quoted rates and a bare `endTimestamp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeTrialSnapshot {
    pub perp_cross_base_rate: String,
    pub perp_add_base_rate: String,
    pub spot_cross_base_rate: String,
    pub spot_add_base_rate: String,
    pub end_timestamp: u64,
}

/// Staking link enum matching `0x2ed73c0` (`RE-011-i3921-info-api-json-serializers-wave1-115`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakingLinkStatus {
    Requested { staking_user: [u8; 20] },
    TradingUser { staking_user: [u8; 20] },
    StakingUser { trading_user: [u8; 20] },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserFeesSnapshot {
    pub daily_user_vlm: Vec<DailyUserVlmEntry>,
    pub fee_schedule: FeeScheduleSnapshot,
    pub user_cross_rate: String,
    pub user_add_rate: String,
    pub user_spot_cross_rate: String,
    pub user_spot_add_rate: String,
    pub active_referral_discount: String,
    pub trial: Option<FeeTrialSnapshot>,
    pub fee_trial_escrow: String,
    pub next_trial_available_timestamp: Option<u64>,
    pub staking_link: Option<StakingLinkStatus>,
    pub active_staking_discount: StakingDiscountTier,
}

impl Default for UserFeesSnapshot {
    fn default() -> Self {
        let fs = FeeScheduleSnapshot::default();
        Self {
            daily_user_vlm: Vec::new(),
            user_cross_rate: fs.cross.clone(),
            user_add_rate: fs.add.clone(),
            user_spot_cross_rate: fs.spot_cross.clone(),
            user_spot_add_rate: fs.spot_add.clone(),
            fee_schedule: fs,
            active_referral_discount: "0.0".to_string(),
            trial: None,
            fee_trial_escrow: "0.0".to_string(),
            next_trial_available_timestamp: None,
            staking_link: None,
            active_staking_discount: StakingDiscountTier::default(),
        }
    }
}

/// `"key":"text"` pairs joined by commas, each value through `write_json_str`.
fn quoted_fields(out: &mut String, fields: &[(&str, &str)]) {
    for (i, (key, value)) in fields.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
        write_json_str(out, value);
    }
}

fn staking_discount_json(out: &mut String, t: &StakingDiscountTier) {
    out.push('{');
    quoted_fields(
        out,
        &[("bpsOfMaxSupply", &t.bps_of_max_supply), ("discount", &t.discount)],
    );
    out.push('}');
}

impl UserFeesSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"dailyUserVlm":["#);
        for (i, d) in self.daily_user_vlm.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push('{');
            quoted_fields(
                &mut out,
                &[
                    ("date", &d.date),
                    ("userCross", &d.user_cross),
                    ("userAdd", &d.user_add),
                    ("exchange", &d.exchange),
                ],
            );
            out.push('}');
        }
        let s = &self.fee_schedule;
        out.push_str(r#"],"feeSchedule":{"#);
        quoted_fields(
            &mut out,
            &[
                ("cross", &s.cross),
                ("add", &s.add),
                ("spotCross", &s.spot_cross),
                ("spotAdd", &s.spot_add),
            ],
        );
        out.push_str(r#","tiers":{"vip":["#);
        for (i, t) in s.vip.iter().enumerate() {
            out.push_str(if i == 0 { "{" } else { ",{" });
            quoted_fields(
                &mut out,
                &[
                    ("ntlCutoff", &t.ntl_cutoff),
                    ("cross", &t.cross),
                    ("add", &t.add),
                    ("spotCross", &t.spot_cross),
                    ("spotAdd", &t.spot_add),
                ],
            );
            out.push('}');
        }
        out.push_str(r#"],"mm":["#);
        for (i, t) in s.mm.iter().enumerate() {
            out.push_str(if i == 0 { "{" } else { ",{" });
            quoted_fields(
                &mut out,
                &[("makerFractionCutoff", &t.maker_fraction_cutoff), ("add", &t.add)],
            );
            out.push('}');
        }
        out.push_str("]},");
        quoted_fields(&mut out, &[("referralDiscount", &s.referral_discount)]);
        out.push_str(r#","stakingDiscountTiers":["#);
        for (i, t) in s.staking_discount_tiers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            staking_discount_json(&mut out, t);
        }
        out.push_str("]},");
        quoted_fields(
            &mut out,
            &[
                ("userCrossRate", &self.user_cross_rate),
                ("userAddRate", &self.user_add_rate),
                ("userSpotCrossRate", &self.user_spot_cross_rate),
                ("userSpotAddRate", &self.user_spot_add_rate),
                ("activeReferralDiscount", &self.active_referral_discount),
            ],
        );
        out.push_str(r#","trial":"#);
        match &self.trial {
            None => out.push_str("null"),
            Some(t) => {
                out.push('{');
                quoted_fields(
                    &mut out,
                    &[
                        ("perpCrossBaseRate", &t.perp_cross_base_rate),
                        ("perpAddBaseRate", &t.perp_add_base_rate),
                        ("spotCrossBaseRate", &t.spot_cross_base_rate),
                        ("spotAddBaseRate", &t.spot_add_base_rate),
                    ],
                );
                let _ = write!(out, r#","endTimestamp":{}}}"#, t.end_timestamp);
            }
        }
        out.push(',');
        quoted_fields(&mut out, &[("feeTrialEscrow", &self.fee_trial_escrow)]);
        out.push_str(r#","nextTrialAvailableTimestamp":"#);
        match self.next_trial_available_timestamp {
            Some(ts) => {
                let _ = write!(out, "{ts}");
            }
            None => out.push_str("null"),
        }
        out.push_str(r#","stakingLink":"#);
        match &self.staking_link {
            None => out.push_str("null"),
            Some(StakingLinkStatus::Requested { staking_user }) => {
                out.push_str(r#"{"type":"requested","stakingUser":"#);
                write_0x_addr(&mut out, staking_user);
                out.push('}');
            }
            Some(StakingLinkStatus::TradingUser { staking_user }) => {
                out.push_str(r#"{"type":"tradingUser","stakingUser":"#);
                write_0x_addr(&mut out, staking_user);
                out.push('}');
            }
            Some(StakingLinkStatus::StakingUser { trading_user }) => {
                out.push_str(r#"{"type":"stakingUser","tradingUser":"#);
                write_0x_addr(&mut out, trading_user);
                out.push('}');
            }
        }
        out.push_str(r#","activeStakingDiscount":"#);
        staking_discount_json(&mut out, &self.active_staking_discount);
        out.push('}');
        out
    }
}

// ============================================================================
// 8. UserRateLimit (`jt[22]`, `0x2ed62e0`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRateLimitSnapshot {
    pub cum_vlm: String,
    pub n_requests_used: u64,
    pub n_requests_cap: u64,
    pub n_requests_surplus: u64,
}

impl Default for UserRateLimitSnapshot {
    fn default() -> Self {
        Self {
            cum_vlm: "0.0".to_string(),
            n_requests_used: 0,
            n_requests_cap: 10_000,
            n_requests_surplus: 0,
        }
    }
}

impl UserRateLimitSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"cumVlm":"#);
        write_json_str(&mut out, &self.cum_vlm);
        let _ = write!(
            out,
            r#","nRequestsUsed":{},"nRequestsCap":{},"nRequestsSurplus":{}}}"#,
            self.n_requests_used, self.n_requests_cap, self.n_requests_surplus
        );
        out
    }
}

// ============================================================================
// 9, 10, 11. DeployAuctionStatus (`0x2f05cc0`) & SpotDeployState (`0x2f05e40`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployAuctionStatusSnapshot {
    pub start_time_seconds: u64,
    pub duration_seconds: u64,
    pub start_gas: String,
    pub current_gas: Option<String>,
    pub end_gas: Option<String>,
}

impl DeployAuctionStatusSnapshot {
    pub fn write_json(&self, out: &mut String) {
        let _ = write!(
            out,
            r#"{{"startTimeSeconds":{},"durationSeconds":{},"startGas":"#,
            self.start_time_seconds, self.duration_seconds
        );
        write_json_str(out, &self.start_gas);
        out.push_str(r#","currentGas":"#);
        write_opt_str(out, self.current_gas.as_deref());
        out.push_str(r#","endGas":"#);
        write_opt_str(out, self.end_gas.as_deref());
        out.push('}');
    }
}

pub fn deploy_auction_status_json(opt: Option<&DeployAuctionStatusSnapshot>) -> String {
    match opt {
        Some(a) => {
            let mut out = String::new();
            a.write_json(&mut out);
            out
        }
        None => "null".to_string(),
    }
}

/// One row of the #115 spotDeployState reply (0x2f05f60). Collections keep
/// their input order. As with max_supply, balances are already decimal text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotDeployTokenState {
    pub token: u64,
    pub spec_name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub full_name: Option<String>,
    pub deployer_trading_fee_share: String,
    pub spots: Vec<u64>,
    pub max_supply: Option<String>,
    pub hyperliquidity_genesis_balance: String,
    pub total_genesis_balance_wei: String,
    pub user_genesis_balances: Vec<([u8; 20], String)>,
    pub existing_token_genesis_balances: Vec<(u64, String)>,
    pub blacklist_users: Vec<[u8; 20]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotDeployStateSnapshot {
    pub states: Vec<SpotDeployTokenState>,
    pub gas_auction: Option<DeployAuctionStatusSnapshot>,
}

// The four collection fields are present even when the vector is empty.
fn write_array<T>(out: &mut String, rows: &[T], item: impl Fn(&mut String, &T)) {
    out.push('[');
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        item(out, row);
    }
    out.push(']');
}

impl SpotDeployStateSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"states":["#);
        for (i, s) in self.states.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, r#"{{"token":{},"spec":{{"name":"#, s.token);
            write_json_str(&mut out, &s.spec_name);
            let _ = write!(
                out,
                r#","szDecimals":{},"weiDecimals":{}}},"fullName":"#,
                s.sz_decimals, s.wei_decimals
            );
            write_opt_str(&mut out, s.full_name.as_deref());
            out.push_str(r#","deployerTradingFeeShare":"#);
            write_json_str(&mut out, &s.deployer_trading_fee_share);
            out.push_str(r#","spots":"#);
            write_array(&mut out, &s.spots, |out, spot| {
                let _ = write!(out, "{spot}");
            });
            out.push_str(r#","maxSupply":"#);
            write_opt_str(&mut out, s.max_supply.as_deref());
            out.push_str(r#","hyperliquidityGenesisBalance":"#);
            write_json_str(&mut out, &s.hyperliquidity_genesis_balance);
            out.push_str(r#","totalGenesisBalanceWei":"#);
            write_json_str(&mut out, &s.total_genesis_balance_wei);
            out.push_str(r#","userGenesisBalances":"#);
            write_array(
                &mut out,
                &s.user_genesis_balances,
                |out, (user, balance)| {
                    out.push('[');
                    write_0x_addr(out, user);
                    out.push(',');
                    write_json_str(out, balance);
                    out.push(']');
                },
            );
            out.push_str(r#","existingTokenGenesisBalances":"#);
            write_array(
                &mut out,
                &s.existing_token_genesis_balances,
                |out, (token, balance)| {
                    let _ = write!(out, "[{token},");
                    write_json_str(out, balance);
                    out.push(']');
                },
            );
            out.push_str(r#","blacklistUsers":"#);
            write_array(&mut out, &s.blacklist_users, write_0x_addr);
            out.push('}');
        }
        out.push_str(r#"],"gasAuction":"#);
        match &self.gas_auction {
            Some(a) => a.write_json(&mut out),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }
}

// ============================================================================
// 12. Votes (`jt[26]`, `0x2eafb90` -> `0x2ed83c0`)
// ============================================================================

/// Vote choice: one byte at row +0x28, written by 0x2ec27c0 as a unit-variant name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}

impl VoteChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Abstain => "abstain",
        }
    }
}

/// One row of the votes reply (48 B in #115, row writer 0x2ed83c0): a 32-byte id at +0x00
/// written as 0x and 64 lowercase hex digits (0x2ebd440), the amount at +0x20 and the
/// choice at +0x28. RE-015-i3921-info-reply-bytes-115.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceVoteEntry {
    pub id: [u8; 32],
    pub choice: VoteChoice,
    pub amount: u64,
}

pub fn votes_json(rows: &[GovernanceVoteEntry]) -> String {
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"0x"#);
        for b in r.id {
            let _ = write!(out, "{b:02x}");
        }
        let _ = write!(
            out,
            r#"","choice":"{}","amount":{}}}"#,
            r.choice.as_str(),
            r.amount
        );
    }
    out.push(']');
    out
}

// ============================================================================
// 13. Delegations (`jt[27]`, `0x2eb7600` -> `0x2ed8120`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationEntry {
    pub validator: [u8; 20],
    pub amount: String,
    pub locked_until_timestamp: u64,
}

pub fn delegations_json(rows: &[DelegationEntry]) -> String {
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"validator":"#);
        write_0x_addr(&mut out, &r.validator);
        out.push_str(r#","amount":"#);
        write_json_str(&mut out, &r.amount);
        let _ = write!(
            out,
            r#","lockedUntilTimestamp":{}}}"#,
            r.locked_until_timestamp
        );
    }
    out.push(']');
    out
}

// ============================================================================
// 14. UserToMultiSigSigners (`jt[30]`, `0x2ef76e0` -> `0x2f19210`)
// ============================================================================

/// Signers of a multi-sig user (writer 0x2f19210). The users are a BTreeSet of addresses in
/// #115 (leaf keys of 20 bytes, destructor 0x2f0c9d0), so the reply lists them sorted and
/// without repeats. RE-015-i3921-info-reply-bytes-115.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSigSignersSnapshot {
    pub authorized_users: std::collections::BTreeSet<[u8; 20]>,
    pub threshold: u64,
}

/// Reply of `userRole` (arm 31 of `0x2f00c30`, constructor `0x2efddf0`, writer `0x2ee27b0`).
/// The payload is a tag byte with the address at +1 for `Agent` and `SubAccount`; the writer
/// branches on the tag through the table at `0x64230c` and writes the address under `data`.
/// RE-015-i3921-info-reply-bytes-115.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UserRoleReply {
    #[default]
    Missing,
    User,
    Agent { user: [u8; 20] },
    Vault,
    SubAccount { master: [u8; 20] },
}

impl UserRoleReply {
    pub fn to_json(&self) -> String {
        let (role, data) = match self {
            Self::Missing => ("missing", None),
            Self::User => ("user", None),
            Self::Agent { user } => ("agent", Some(("user", user))),
            Self::Vault => ("vault", None),
            Self::SubAccount { master } => ("subAccount", Some(("master", master))),
        };
        let mut out = format!(r#"{{"role":"{role}""#);
        if let Some((key, address)) = data {
            let _ = write!(out, r#","data":{{"{key}":"#);
            write_0x_addr(&mut out, address);
            out.push('}');
        }
        out.push('}');
        out
    }
}

/// Reply of `perpsAtOpenInterestCap` (arm 32, constructor `0x2ef4640`): the payload is a
/// `BTreeSet<String>` (leaf 0x118 B, internal node 0x178 B, both freed by the arm's drop
/// `0x2f0d2a0`), so the coins come out sorted and unique.
pub fn perps_at_open_interest_cap_json(coins: &std::collections::BTreeSet<String>) -> String {
    let mut out = String::from("[");
    for (i, coin) in coins.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_json_str(&mut out, coin);
    }
    out.push(']');
    out
}

pub fn multisig_signers_json(opt: Option<&MultiSigSignersSnapshot>) -> String {
    let Some(ms) = opt else {
        return "null".to_string();
    };
    let mut out = String::from(r#"{"authorizedUsers":["#);
    for (i, u) in ms.authorized_users.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_0x_addr(&mut out, u);
    }
    let _ = write!(out, r#"],"threshold":{}}}"#, ms.threshold);
    out
}

// ============================================================================
// 15. PerpDexLimits (`jt[36]`, `0x2ef6430` -> `0x2f15410`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpDexLimitsSnapshot {
    pub total_oi_cap: String,
    pub oi_sz_cap_per_perp: String,
    pub max_transfer_ntl: String,
    pub coin_to_oi_cap: Vec<(String, String)>,
}

pub fn perp_dex_limits_json(opt: Option<&PerpDexLimitsSnapshot>) -> String {
    let Some(lim) = opt else {
        return "null".to_string();
    };
    let mut out = String::from(r#"{"totalOiCap":"#);
    write_json_str(&mut out, &lim.total_oi_cap);
    out.push_str(r#","oiSzCapPerPerp":"#);
    write_json_str(&mut out, &lim.oi_sz_cap_per_perp);
    out.push_str(r#","maxTransferNtl":"#);
    write_json_str(&mut out, &lim.max_transfer_ntl);
    out.push_str(r#","coinToOiCap":["#);
    for (i, (coin, cap)) in lim.coin_to_oi_cap.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        write_json_str(&mut out, coin);
        out.push(',');
        write_json_str(&mut out, cap);
        out.push(']');
    }
    out.push_str("]}");
    out
}

// ============================================================================
// 16. ValidatorL1Votes (`jt[33]`, `0x2eb6900` -> row writer `0x2ed6430`)
// ============================================================================
//
// RE-015-i3921-info-reply-bytes-115 interprets this arm on #115 bytes. A row
// (0xe0 B) holds the voters as an optional address set at +0, the voted action
// at +0x20, expireTime at +0xd0 and quorumReached at +0xd8. The writer emits
// expireTime, action, votes, quorumReached in that order; `action` is the
// externally tagged action enum (`0x2ee2f60`), and `votes` is `null` or the
// voters as sorted address strings, with no weights.

/// The voted action, as written by `0x2ee2f60` (one-letter keys at `0x6423e1`).
/// Variant names follow `node115-alt-trading-action-deserialize`'s
/// `ValidatorL1VoteAction`. The outcome-deploy variant `O` (entry 5, writer
/// `0x2f10d70`) is modelled for all 13 operation kinds, each run on #115 bytes in
/// RE-015-i3921-validator-l1-vote-outcome-115.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatorL1VoteAction {
    /// `{"D":"<text>"}`: a String at +0x08.
    D(String),
    /// `{"Q":["0x<user>",<bool>]}`: bool at +0x08, user at +0x09.
    QuarantineUser([u8; 20], bool),
    /// `{"C":["<token>","0x<user>"]}`: String at +0x08, user at +0x20.
    CanonicalTokenDeployer(String, [u8; 20]),
    /// `{"P":["<dex>",<bool>]}`: String at +0x08, bool at +0x20.
    DisablePerpDex(String, bool),
    /// `{"G":["<coin>",<bool>]}`: same layout as `P` (shared code at `0x2ee325e`).
    AllowHip3GrowthMode(String, bool),
    /// `{"E":{"token":N,"technicalStaker":..,"treasuryStaker":..,
    /// "treasuryEvmAddress":..,"evmRebalanceContract":..}}`.
    ModifyAqav2 {
        token: u64,
        technical_staker: [u8; 20],
        treasury_staker: [u8; 20],
        treasury_evm_address: [u8; 20],
        evm_rebalance_contract: [u8; 20],
    },
    /// `{"O":{"<operation>":..}}`: an outcome deploy operation, written by `0x2f10d70`.
    OutcomeDeploy(OutcomeDeployVote),
}

/// `OutcomeArgs` (0x68 B, writer `0x2f12880`): `quoteToken` u64 +0x60,
/// `nameAndDescription` Strings +0x00/+0x18, `sideNames` Strings +0x30/+0x48.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeArgsVote {
    pub quote_token: u64,
    pub name_and_description: (String, String),
    pub side_names: (String, String),
}

/// `OutcomeSettlement` (0x98 B, writer `0x2f10ab0`): `outcome` u64 +0x90,
/// `settleFraction` String +0x00 (written as stored text), `details` +0x18,
/// `nameAndDescription` +0x30/+0x48, `sideNames` +0x60/+0x78.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeSettlementVote {
    pub outcome: u64,
    pub settle_fraction: String,
    pub details: String,
    pub name_and_description: (String, String),
    pub side_names: (String, String),
}

/// One 0x16-byte sub-deployer input: `allowed` +0, variant +1, user +2; written
/// as `{"variant","user","allowed"}`. The variant byte takes the same five names, in
/// the same order, as `OutcomeSubDeployerVariant` above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubDeployerVote {
    pub variant: OutcomeSubDeployerVariant,
    pub user: [u8; 20],
    pub allowed: bool,
}

/// `Template` (0x98 B, writer `0x2f10c20`): id String +0x00, `nameAndDescription`
/// +0x18/+0x30, `keywordToHint` map +0x48, role +0x68 (writer `0x2f122b0`).
/// Unlike an `outcomeTemplates` row, the two texts are one pair after the role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateVote {
    pub id: String,
    pub role: OutcomeTemplateRole,
    pub name_and_description: (String, String),
    /// Pairs in the source map's iteration order (ring or tree).
    pub keyword_to_hint: Vec<(String, OutcomeTemplateHint)>,
}

/// `TemplateInstance` (0x38 B, writer `0x2f129d0`): id String +0x00,
/// `keywordToValue` map +0x18, kept in its iteration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateInstanceVote {
    pub id: String,
    pub keyword_to_value: Vec<(String, String)>,
}

/// Instance with a fee (0x50 B, writer `0x2f12730`): id String +0x00,
/// `deployerFeeScale` String +0x18 (written last, as stored text),
/// `keywordToValue` map +0x30.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PricedTemplateInstanceVote {
    pub id: String,
    pub keyword_to_value: Vec<(String, String)>,
    pub deployer_fee_scale: String,
}

/// The operation inside `O`: its first word is `i64::MIN ^ kind` (table
/// `0x643d60`); kind 8 holds a template's String capacity there instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutcomeDeployVote {
    /// Kind 0, args at +8.
    RegisterTokensAndStandaloneOutcome(OutcomeArgsVote),
    /// Kind 1: Strings +8/+0x20 and +0x38/+0x50, outcomes Vec +0x68 (0x30-byte
    /// rows), quoteToken +0x80.
    RegisterTokensAndQuestion {
        quote_token: u64,
        question_name_and_description: (String, String),
        fallback_name_and_description: (String, String),
        named_outcomes: Vec<(String, String)>,
    },
    /// Kind 2, settlement at +8.
    SettleOutcome(OutcomeSettlementVote),
    /// Kind 3: Strings +8/+0x20, question +0x38, settlements B-tree set +0x40.
    /// The set is written in its iteration order, which is the order kept here;
    /// the node's settlement compare (`0x38ff720`) is not interpreted.
    SettleQuestion2 {
        question: u64,
        outcome_settlements: Vec<OutcomeSettlementVote>,
        name_and_description: (String, String),
    },
    /// Kind 4: description String +8, outcome +0x20.
    ChangeOutcomeDescription { outcome: u64, description: String },
    /// Kind 5: args at +8, question +0x70.
    RegisterAndAssociateNamedOutcome {
        question: u64,
        args: OutcomeArgsVote,
    },
    /// Kind 6: description String +8, question +0x20.
    ChangeQuestionDescription { question: u64, description: String },
    /// Kind 7, template at +8.
    RegisterTemplate(TemplateVote),
    /// Kind 8: question template +0x00, Vec of 0x98-byte templates +0x98.
    RegisterTemplateGroup {
        question_template: TemplateVote,
        named_outcome_templates: Vec<TemplateVote>,
    },
    /// Kind 9, instance at +8.
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstanceVote),
    /// Kind 10: instance +8, Vec of 0x38-byte instances +0x58.
    RegisterQuestionFromTemplate {
        question_template_instance: PricedTemplateInstanceVote,
        named_outcome_template_instances: Vec<TemplateInstanceVote>,
    },
    /// Kind 11: instance +8, question +0x40.
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: u64,
        named_outcome_template_instance: TemplateInstanceVote,
    },
    /// Kind 12: Vec of inputs at +8.
    SetSubDeployers(Vec<SubDeployerVote>),
}

fn write_str_pair(out: &mut String, pair: &(String, String)) {
    out.push('[');
    write_json_str(out, &pair.0);
    out.push(',');
    write_json_str(out, &pair.1);
    out.push(']');
}

fn write_items<T>(out: &mut String, items: &[T], mut item: impl FnMut(&mut String, &T)) {
    out.push('[');
    for (i, row) in items.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        item(out, row);
    }
    out.push(']');
}

impl TemplateVote {
    fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"id":"#);
        write_json_str(out, &self.id);
        out.push_str(r#","role":"#);
        self.role.write_json(out);
        out.push_str(r#","nameAndDescription":"#);
        write_str_pair(out, &self.name_and_description);
        out.push_str(r#","keywordToHint":"#);
        write_items(out, &self.keyword_to_hint, |out, (keyword, hint)| {
            out.push('[');
            write_json_str(out, keyword);
            let _ = write!(out, r#","{}"]"#, hint.as_str());
        });
        out.push('}');
    }
}

fn write_instance(out: &mut String, id: &str, values: &[(String, String)], scale: Option<&str>) {
    out.push_str(r#"{"id":"#);
    write_json_str(out, id);
    out.push_str(r#","keywordToValue":"#);
    write_items(out, values, write_str_pair);
    if let Some(scale) = scale {
        out.push_str(r#","deployerFeeScale":"#);
        write_json_str(out, scale);
    }
    out.push('}');
}

impl TemplateInstanceVote {
    fn write_json(&self, out: &mut String) {
        write_instance(out, &self.id, &self.keyword_to_value, None);
    }
}

impl PricedTemplateInstanceVote {
    fn write_json(&self, out: &mut String) {
        write_instance(out, &self.id, &self.keyword_to_value, Some(&self.deployer_fee_scale));
    }
}

impl OutcomeArgsVote {
    fn write_json(&self, out: &mut String) {
        let _ = write!(
            out,
            r#"{{"quoteToken":{},"nameAndDescription":"#,
            self.quote_token
        );
        write_str_pair(out, &self.name_and_description);
        out.push_str(r#","sideNames":"#);
        write_str_pair(out, &self.side_names);
        out.push('}');
    }
}

impl OutcomeSettlementVote {
    fn write_json(&self, out: &mut String) {
        let _ = write!(out, r#"{{"outcome":{},"settleFraction":"#, self.outcome);
        write_json_str(out, &self.settle_fraction);
        out.push_str(r#","details":"#);
        write_json_str(out, &self.details);
        out.push_str(r#","nameAndDescription":"#);
        write_str_pair(out, &self.name_and_description);
        out.push_str(r#","sideNames":"#);
        write_str_pair(out, &self.side_names);
        out.push('}');
    }
}

impl OutcomeDeployVote {
    fn write_json(&self, out: &mut String) {
        let number_and_text = |out: &mut String, tag: &str, key: &str, n: u64, text: &str| {
            let _ = write!(out, r#"{{"{tag}":{{"{key}":{n},"description":"#);
            write_json_str(out, text);
            out.push_str("}}");
        };
        match self {
            Self::RegisterTokensAndStandaloneOutcome(args) => {
                out.push_str(r#"{"registerTokensAndStandaloneOutcome":"#);
                args.write_json(out);
                out.push('}');
            }
            Self::RegisterTokensAndQuestion {
                quote_token,
                question_name_and_description,
                fallback_name_and_description,
                named_outcomes,
            } => {
                let _ = write!(
                    out,
                    r#"{{"registerTokensAndQuestion":{{"quoteToken":{quote_token},"questionNameAndDescription":"#
                );
                write_str_pair(out, question_name_and_description);
                out.push_str(r#","fallbackNameAndDescription":"#);
                write_str_pair(out, fallback_name_and_description);
                out.push_str(r#","namedOutcomes":["#);
                for (i, pair) in named_outcomes.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    write_str_pair(out, pair);
                }
                out.push_str("]}}");
            }
            Self::SettleOutcome(s) => {
                out.push_str(r#"{"settleOutcome":"#);
                s.write_json(out);
                out.push('}');
            }
            Self::SettleQuestion2 {
                question,
                outcome_settlements,
                name_and_description,
            } => {
                let _ = write!(
                    out,
                    r#"{{"settleQuestion2":{{"question":{question},"outcomeSettlements":["#
                );
                for (i, s) in outcome_settlements.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    s.write_json(out);
                }
                out.push_str(r#"],"nameAndDescription":"#);
                write_str_pair(out, name_and_description);
                out.push_str("}}");
            }
            Self::ChangeOutcomeDescription {
                outcome,
                description,
            } => number_and_text(
                out,
                "changeOutcomeDescription",
                "outcome",
                *outcome,
                description,
            ),
            Self::RegisterAndAssociateNamedOutcome { question, args } => {
                let _ = write!(
                    out,
                    r#"{{"registerAndAssociateNamedOutcome":{{"question":{question},"args":"#
                );
                args.write_json(out);
                out.push_str("}}");
            }
            Self::ChangeQuestionDescription {
                question,
                description,
            } => number_and_text(
                out,
                "changeQuestionDescription",
                "question",
                *question,
                description,
            ),
            Self::RegisterTemplate(template) => {
                out.push_str(r#"{"registerTemplate":"#);
                template.write_json(out);
                out.push('}');
            }
            Self::RegisterTemplateGroup {
                question_template,
                named_outcome_templates,
            } => {
                out.push_str(r#"{"registerTemplateGroup":{"questionTemplate":"#);
                question_template.write_json(out);
                out.push_str(r#","namedOutcomeTemplates":"#);
                write_items(out, named_outcome_templates, |out, t| t.write_json(out));
                out.push_str("}}");
            }
            Self::RegisterStandaloneOutcomeFromTemplate(instance) => {
                out.push_str(r#"{"registerStandaloneOutcomeFromTemplate":"#);
                instance.write_json(out);
                out.push('}');
            }
            Self::RegisterQuestionFromTemplate {
                question_template_instance,
                named_outcome_template_instances,
            } => {
                out.push_str(r#"{"registerQuestionFromTemplate":{"questionTemplateInstance":"#);
                question_template_instance.write_json(out);
                out.push_str(r#","namedOutcomeTemplateInstances":"#);
                write_items(out, named_outcome_template_instances, |out, t| t.write_json(out));
                out.push_str("}}");
            }
            Self::RegisterAndAssociateNamedOutcomeFromTemplate {
                question,
                named_outcome_template_instance,
            } => {
                let _ = write!(
                    out,
                    r#"{{"registerAndAssociateNamedOutcomeFromTemplate":{{"question":{question},"namedOutcomeTemplateInstance":"#
                );
                named_outcome_template_instance.write_json(out);
                out.push_str("}}");
            }
            Self::SetSubDeployers(rows) => {
                out.push_str(r#"{"setSubDeployers":["#);
                for (i, r) in rows.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    let _ = write!(out, r#"{{"variant":"{}","user":"#, r.variant.as_wire_str());
                    write_0x_addr(out, &r.user);
                    let _ = write!(out, r#","allowed":{}}}"#, r.allowed);
                }
                out.push_str("]}");
            }
        }
    }
}

impl ValidatorL1VoteAction {
    fn write_json(&self, out: &mut String) {
        let pair_str_bool = |out: &mut String, tag: &str, s: &str, b: bool| {
            let _ = write!(out, r#"{{"{tag}":["#);
            write_json_str(out, s);
            let _ = write!(out, ",{b}]}}");
        };
        match self {
            Self::D(text) => {
                out.push_str(r#"{"D":"#);
                write_json_str(out, text);
                out.push('}');
            }
            Self::QuarantineUser(user, b) => {
                out.push_str(r#"{"Q":["#);
                write_0x_addr(out, user);
                let _ = write!(out, ",{b}]}}");
            }
            Self::CanonicalTokenDeployer(token, user) => {
                out.push_str(r#"{"C":["#);
                write_json_str(out, token);
                out.push(',');
                write_0x_addr(out, user);
                out.push_str("]}");
            }
            Self::DisablePerpDex(dex, b) => pair_str_bool(out, "P", dex, *b),
            Self::AllowHip3GrowthMode(coin, b) => pair_str_bool(out, "G", coin, *b),
            Self::ModifyAqav2 {
                token,
                technical_staker,
                treasury_staker,
                treasury_evm_address,
                evm_rebalance_contract,
            } => {
                let _ = write!(out, r#"{{"E":{{"token":{token},"technicalStaker":"#);
                write_0x_addr(out, technical_staker);
                out.push_str(r#","treasuryStaker":"#);
                write_0x_addr(out, treasury_staker);
                out.push_str(r#","treasuryEvmAddress":"#);
                write_0x_addr(out, treasury_evm_address);
                out.push_str(r#","evmRebalanceContract":"#);
                write_0x_addr(out, evm_rebalance_contract);
                out.push_str("}}");
            }
            Self::OutcomeDeploy(op) => {
                out.push_str(r#"{"O":"#);
                op.write_json(out);
                out.push('}');
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorL1VoteEntry {
    pub expire_time: u64,
    pub action: ValidatorL1VoteAction,
    /// `None` is written as `null`; a set is written in key order.
    pub votes: Option<std::collections::BTreeSet<[u8; 20]>>,
    pub quorum_reached: bool,
}

pub fn validator_l1_votes_json(rows: &[ValidatorL1VoteEntry]) -> String {
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, r#"{{"expireTime":{},"action":"#, r.expire_time);
        r.action.write_json(&mut out);
        out.push_str(r#","votes":"#);
        match &r.votes {
            None => out.push_str("null"),
            Some(voters) => {
                out.push('[');
                for (j, v) in voters.iter().enumerate() {
                    if j != 0 {
                        out.push(',');
                    }
                    write_0x_addr(&mut out, v);
                }
                out.push(']');
            }
        }
        let _ = write!(out, r#","quorumReached":{}}}"#, r.quorum_reached);
    }
    out.push(']');
    out
}

// ============================================================================
// 17. MarginTable (`jt[34]`, `0x2f13b90` -> `0x2f13a70`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarginTierEntry {
    pub lower_bound: String,
    /// One byte: 0x2f13a70 writes it through the u8 writer 0x2ec0710 (movzbl at 0x2ec07b9).
    pub max_leverage: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarginTableSnapshot {
    pub description: String,
    pub margin_tiers: Vec<MarginTierEntry>,
}

impl MarginTableSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"description":"#);
        write_json_str(&mut out, &self.description);
        out.push_str(r#","marginTiers":["#);
        for (i, t) in self.margin_tiers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(r#"{"lowerBound":"#);
            write_json_str(&mut out, &t.lower_bound);
            let _ = write!(out, r#","maxLeverage":{}}}"#, t.max_leverage);
        }
        out.push_str("]}");
        out
    }
}

/// Lowest custom margin-table id: #115 `0x297c430` compares the id with 50 (`cmp $0x32` at
/// `0x297c476`) and answers a lower id without consulting the DEX's custom map.
pub const FIRST_CUSTOM_MARGIN_TABLE_ID: u32 = 50;

/// The #115 built-in margin table `id` (< 50): the resolver `0x3c43150` returns an empty
/// description and the row the initializer `0x38dfb50` built, which is empty for 0 and one tier
/// at lower bound 0 with leverage `id` otherwise (RE-007-node115-margin-search-users,
/// RE-012-i11361-built-in-margin-tables). The bound is written as the quoted decimal `"0.0"`.
pub fn builtin_margin_table(id: u32) -> MarginTableSnapshot {
    assert!(id < FIRST_CUSTOM_MARGIN_TABLE_ID, "built-in margin table id {id}");
    let mut table = MarginTableSnapshot::default();
    if id != 0 {
        table.margin_tiers.push(MarginTierEntry {
            lower_bound: "0.0".to_string(),
            max_leverage: id as u8,
        });
    }
    table
}

// ============================================================================
// 18. PerpDexStatus (`jt[38]`, `0x2f15560`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpDexStatusSnapshot {
    pub total_net_deposit: String,
}

impl Default for PerpDexStatusSnapshot {
    fn default() -> Self {
        Self {
            total_net_deposit: "0.0".to_string(),
        }
    }
}

impl PerpDexStatusSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"totalNetDeposit":"#);
        write_json_str(&mut out, &self.total_net_deposit);
        out.push('}');
        out
    }
}

// ============================================================================
// 19. BorrowLendUserState (`jt[39]`, `0x2ef5180` -> `0x2f0fd90` + `0x2eae410` + `0x2f0f940` + `0x2ebef70` + `0x2f0fc70` + `0x2ebed90` + `0x2edeef0` + `0x2ec4170`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorrowLendHealth {
    Healthy,
    AtRisk,
    PartialLiquidatable,
    FullLiquidatable,
}

impl BorrowLendHealth {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::AtRisk => "atRisk",
            Self::PartialLiquidatable => "partialLiquidatable",
            Self::FullLiquidatable => "fullLiquidatable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct BorrowLendAmount {
    pub basis: f64,
    pub value: f64,
}

impl BorrowLendAmount {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"basis":"#);
        write_json_str(out, &super::wire_amount(self.basis));
        out.push_str(r#","value":"#);
        write_json_str(out, &super::wire_amount(self.value));
        out.push('}');
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct BorrowLendTokenState {
    pub borrow: Option<BorrowLendAmount>,
    pub supply: Option<BorrowLendAmount>,
}

impl BorrowLendTokenState {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"borrow":"#);
        match &self.borrow {
            Some(amount) => amount.write_json(out),
            None => out.push_str("null"),
        }
        out.push_str(r#","supply":"#);
        match &self.supply {
            Some(amount) => amount.write_json(out),
            None => out.push_str("null"),
        }
        out.push('}');
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BorrowLendUserStateSnapshot {
    pub token_to_state: Vec<(u64, BorrowLendTokenState)>,
    pub health: Option<BorrowLendHealth>,
    pub health_factor: Option<f64>,
}

impl Default for BorrowLendUserStateSnapshot {
    /// The reply for a user without a borrow-lend position: no token
    /// rows, `healthy`, and no health factor (#115 `0x2a3c600` /
    /// `0x2a47db0`, as `hl-node`'s refused-writer reply already
    /// constructs it). The handler serves this default for a user
    /// absent from its snapshot map, so a derived default answered
    /// that user with `"health":null` instead.
    fn default() -> Self {
        Self {
            token_to_state: Vec::new(),
            health: Some(BorrowLendHealth::Healthy),
            health_factor: None,
        }
    }
}

impl BorrowLendUserStateSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from(r#"{"tokenToState":["#);
        for (i, (tok, st)) in self.token_to_state.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, "[{tok},");
            st.write_json(&mut out);
            out.push(']');
        }
        out.push_str(r#"],"health":"#);
        match self.health {
            Some(h) => write_json_str(&mut out, h.as_wire_str()),
            None => out.push_str("null"),
        }
        out.push_str(r#","healthFactor":"#);
        write_opt_str(
            &mut out,
            self.health_factor.map(super::wire_amount).as_deref(),
        );
        out.push('}');
        out
    }
}

// ============================================================================
// 20 & 21. BorrowLendReserveState (`jt[40]`, `0x2ef85d0` -> `0x2f0fa60`) & AllBorrowLendReserveStates (`jt[41]`, `0x2ef94c0` -> `0x2eb1f00`)
// ============================================================================

/// Matches `BoleReserveInfo` (`0x2f0fa60`, `RE-011-i3921-info-api-json-serializers-wave1-115`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BorrowLendReserveStateSnapshot {
    pub borrow_yearly_rate: String,
    pub supply_yearly_rate: String,
    pub balance: String,
    pub utilization: Option<String>,
    pub oracle_px: Option<String>,
    pub ltv: String,
    pub total_supplied: Option<String>,
    pub total_borrowed: Option<String>,
}

impl BorrowLendReserveStateSnapshot {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"borrowYearlyRate":"#);
        write_json_str(out, &self.borrow_yearly_rate);
        out.push_str(r#","supplyYearlyRate":"#);
        write_json_str(out, &self.supply_yearly_rate);
        out.push_str(r#","balance":"#);
        write_json_str(out, &self.balance);
        out.push_str(r#","utilization":"#);
        write_opt_str(out, self.utilization.as_deref());
        out.push_str(r#","oraclePx":"#);
        write_opt_str(out, self.oracle_px.as_deref());
        out.push_str(r#","ltv":"#);
        write_json_str(out, &self.ltv);
        out.push_str(r#","totalSupplied":"#);
        write_opt_str(out, self.total_supplied.as_deref());
        out.push_str(r#","totalBorrowed":"#);
        write_opt_str(out, self.total_borrowed.as_deref());
        out.push('}');
    }
}

pub fn borrow_lend_reserve_state_json(opt: Option<&BorrowLendReserveStateSnapshot>) -> String {
    match opt {
        Some(r) => {
            let mut out = String::new();
            r.write_json(&mut out);
            out
        }
        None => "null".to_string(),
    }
}

pub fn all_borrow_lend_reserve_states_json<'a>(
    rows: impl IntoIterator<Item = (u64, Option<&'a BorrowLendReserveStateSnapshot>)>,
) -> String {
    let mut out = String::from("[");
    for (i, (tok, r)) in rows.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "[{tok},");
        match r {
            Some(r) => r.write_json(&mut out),
            None => out.push_str("null"),
        }
        out.push(']');
    }
    out.push(']');
    out
}

// ============================================================================
// 22..26. Annotations (`0x2f052a0`), Categories (`0x2eb5140`), Concise (`0x2f05440`)
// ============================================================================

/// Matches `CategoryInfo` (`0x2f052a0`) and `CategoryBrief` (`0x2f05440`) with exact
/// `skip_serializing_if` predicates (`displayName` skipped on `None`, `keywords` skipped on empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetAnnotationSnapshot {
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}

impl AssetAnnotationSnapshot {
    pub fn write_full_json(&self, out: &mut String) {
        out.push_str(r#"{"category":"#);
        write_json_str(out, &self.category);
        out.push_str(r#","description":"#);
        write_json_str(out, &self.description);
        if let Some(dn) = &self.display_name {
            out.push_str(r#","displayName":"#);
            write_json_str(out, dn);
        }
        if !self.keywords.is_empty() {
            out.push_str(r#","keywords":"#);
            write_str_slice(out, &self.keywords);
        }
        out.push('}');
    }

    pub fn write_concise_json(&self, out: &mut String) {
        out.push_str(r#"{"category":"#);
        write_json_str(out, &self.category);
        if let Some(dn) = &self.display_name {
            out.push_str(r#","displayName":"#);
            write_json_str(out, dn);
        }
        if !self.keywords.is_empty() {
            out.push_str(r#","keywords":"#);
            write_str_slice(out, &self.keywords);
        }
        out.push('}');
    }
}

pub fn annotation_opt_json(opt: Option<&AssetAnnotationSnapshot>) -> String {
    match opt {
        Some(a) => {
            let mut out = String::new();
            a.write_full_json(&mut out);
            out
        }
        None => "null".to_string(),
    }
}

/// Emits lexical `(coin, category)` pairs per `0x2eb5140` / `RE-015-node115-perp-category-projection`.
pub fn perp_categories_json<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut out = String::from("[");
    for (i, (coin, cat)) in rows.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        write_json_str(&mut out, coin);
        out.push(',');
        write_json_str(&mut out, cat);
        out.push(']');
    }
    out.push(']');
    out
}

pub fn perp_concise_annotations_json<'a>(
    rows: impl IntoIterator<Item = (&'a str, &'a AssetAnnotationSnapshot)>,
) -> String {
    let mut out = String::from("[");
    for (i, (coin, ann)) in rows.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        write_json_str(&mut out, coin);
        out.push(',');
        ann.write_concise_json(&mut out);
        out.push(']');
    }
    out.push(']');
    out
}

/// Emits `[token, conciseAnnotation]` pairs matching `#115` arm 47 (`0x2eff060` -> `0x2eb8340`,
/// token key writer `0x2ee1ee0` `u64`, concise annotation writer `0x2f05440`).
pub fn token_concise_annotations_json<'a>(
    rows: impl IntoIterator<Item = (u64, &'a AssetAnnotationSnapshot)>,
) -> String {
    let mut out = String::from("[");
    for (i, (tok, ann)) in rows.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, "[{tok},");
        ann.write_concise_json(&mut out);
        out.push(']');
    }
    out.push(']');
    out
}

// ============================================================================
// 27 & 28. SettledOutcome (`jt[48]`, `0x2ef4da0` -> `0x2f16720`) &
//          SettledQuestion (`jt[49]`, `0x2ef7df0` -> `0x2f16880`)
// ============================================================================

/// Side specification element emitted by `0x2f16640` (`{"name":...}`) inside
/// the fixed 2-element `sideSpecs` array (`0x2f01c60`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeSideSpec {
    pub name: String,
}

/// Outcome specification nested under `settledOutcome.spec` (`0x2f16d90`).
///
/// `outcome` is `u64` (`0x2ebb830` -> `0x2ee1ee0`), `sideSpecs` is a fixed
/// 2-element array (`0x2f01c60`) of `{"name":...}` objects (`0x2f16640`),
/// `venue` (`Option<String>`) is omitted when `None` (`0x2f16ebf`), and
/// `deployerFeeScale` (`f64`) is omitted only when its bits are `+0.0`
/// (`0x2f16daf..0x2f16dc6`, `0x2f16ee7`).
#[derive(Clone, Debug, PartialEq)]
pub struct SettledOutcomeSpec {
    pub outcome: u64,
    pub name: String,
    pub description: String,
    pub side_specs: [OutcomeSideSpec; 2],
    pub quote_token: String,
    pub venue: Option<String>,
    pub deployer_fee_scale: f64,
}

impl SettledOutcomeSpec {
    pub fn write_json(&self, out: &mut String) {
        let _ = write!(out, r#"{{"outcome":{},"name":"#, self.outcome);
        write_json_str(out, &self.name);
        out.push_str(r#","description":"#);
        write_json_str(out, &self.description);
        out.push_str(r#","sideSpecs":[{"name":"#);
        write_json_str(out, &self.side_specs[0].name);
        out.push_str(r#"},{"name":"#);
        write_json_str(out, &self.side_specs[1].name);
        out.push_str(r#"}],"quoteToken":"#);
        write_json_str(out, &self.quote_token);
        if let Some(venue) = &self.venue {
            out.push_str(r#","venue":"#);
            write_json_str(out, venue);
        }
        write_outcome_fee(out, "deployerFeeScale", self.deployer_fee_scale);
        out.push('}');
    }
}

/// Question identifier emitted by `0x2f162c0` inside `settledOutcome.question.question`.
///
/// Tag `0` emits `{"active":<u64>}` (`0x644474`, len 6); tag `1` emits
/// `{"settled":<u64>}` (`0x64447a`, len 7). `Option<SettledOutcomeQuestionRef>`
/// niche-packs `None` as tag `2` (`0x2f167d0`), and outer `Option<SettledOutcome>`
/// niche-packs `None` as tag `3` (`0x2ef4dec`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettledOutcomeQuestionId {
    Active(u64),
    Settled(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledOutcomeQuestionRef {
    pub question: SettledOutcomeQuestionId,
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettledOutcomeSnapshot {
    pub spec: SettledOutcomeSpec,
    pub settle_fraction: f64,
    pub details: String,
    pub question: Option<SettledOutcomeQuestionRef>,
}

pub fn settled_outcome_json(opt: Option<&SettledOutcomeSnapshot>) -> String {
    let Some(s) = opt else {
        return "null".to_string();
    };
    let mut out = String::from(r#"{"spec":"#);
    s.spec.write_json(&mut out);
    let _ = write!(
        out,
        r#","settleFraction":"{}","details":"#,
        super::wire_amount(s.settle_fraction)
    );
    write_json_str(&mut out, &s.details);
    if let Some(q) = &s.question {
        match q.question {
            SettledOutcomeQuestionId::Active(id) => {
                let _ = write!(out, r#","question":{{"question":{{"active":{id}}},"name":"#);
            }
            SettledOutcomeQuestionId::Settled(id) => {
                let _ = write!(out, r#","question":{{"question":{{"settled":{id}}},"name":"#);
            }
        }
        write_json_str(&mut out, &q.name);
        out.push_str(r#","description":"#);
        write_json_str(&mut out, &q.description);
        out.push('}');
    }
    out.push('}');
    out
}

/// Present payload of `settledQuestion` (arm 49, constructor `0x2ef7df0`, writer `0x2f16880`).
///
/// `question` (`+0x30`) and `fallbackOutcome` (`+0x38`) are `u64` (`0x2ebb830` -> `0x2ee1ee0`),
/// and `namedOutcomes` (`+0x40`) is a `BTreeSet<u64>` (`0x2ec5f70`, dropped by `0x2f0cfc0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettledQuestionSnapshot {
    pub question: Option<u64>,
    pub name: String,
    pub description: String,
    pub fallback_outcome: u64,
    pub named_outcomes: std::collections::BTreeSet<u64>,
}

/// Applies the `#115` `0x29738e0` rule (`crate::service::settled_question`): a record whose
/// `question` is `None` is reported as no record (`null`).
pub fn settled_question_json(opt: Option<&SettledQuestionSnapshot>) -> String {
    let Some(q) = opt else {
        return "null".to_string();
    };
    let Some(qid) = crate::service::settled_question(Some(q.question)) else {
        return "null".to_string();
    };
    let mut out = String::new();
    let _ = write!(out, r#"{{"question":{qid},"name":"#);
    write_json_str(&mut out, &q.name);
    out.push_str(r#","description":"#);
    write_json_str(&mut out, &q.description);
    let _ = write!(
        out,
        r#","fallbackOutcome":{},"namedOutcomes":"#,
        q.fallback_outcome
    );
    write_u64_set(&mut out, &q.named_outcomes);
    out.push('}');
    out
}

// ============================================================================
// 29. GossipPriorityAuctionStatus (`jt[51]`, `0x2f003b0` -> `0x2eac810` + `0x2eba7a0`)
// ============================================================================

/// Present payload of the #115 `gossipPriorityAuctionStatus` reply (arm 51,
/// constructor `0x2f003b0`): a 2-tuple of `(Vec<Option<Ipv4Addr>>, Vec<DeployAuctionStatus>)`.
/// `0x2eac810` writes each 5-byte slot as `null` or a quoted IPv4 address (`0x2ede2c0` + `0x2ede5f0`);
/// `0x2eba7a0` writes each 56-byte auction row through `0x2f05cc0` without an `Option` wrapper.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipPriorityAuctionStatusSnapshot {
    pub priority_slots: Vec<Option<Ipv4Addr>>,
    pub auctions: Vec<DeployAuctionStatusSnapshot>,
}

impl GossipPriorityAuctionStatusSnapshot {
    pub fn to_json(&self) -> String {
        let mut out = String::from("[[");
        for (i, slot) in self.priority_slots.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            match slot {
                Some(ip) => {
                    let _ = write!(out, r#""{ip}""#);
                }
                None => out.push_str("null"),
            }
        }
        out.push_str("],[");
        for (i, auc) in self.auctions.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            auc.write_json(&mut out);
        }
        out.push_str("]]");
        out
    }
}

/// Node #115 `gossipPriorityAuctionStatus` reply writer (`0x2f003b0`):
/// emits `null` when the outer `Option` is absent (`i64::MIN` niche at `0x2f00404`)
/// and `[priority_slots, auctions]` when present.
pub fn gossip_priority_auction_status_json(
    opt: Option<&GossipPriorityAuctionStatusSnapshot>,
) -> String {
    match opt {
        Some(s) => s.to_json(),
        None => "null".to_string(),
    }
}

// ============================================================================
// 30. OutcomeTemplates (`jt[52]`, `0x2eb5000` -> `0x2ee2640`)
// ============================================================================

/// The role writer at 0x2ee21c0 emits a string only for the unit variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutcomeTemplateRole {
    StandaloneOutcome { side_names: [String; 2] },
    Question,
    QuestionOutcome { parent: String },
}

impl OutcomeTemplateRole {
    fn write_json(&self, out: &mut String) {
        match self {
            Self::StandaloneOutcome { side_names } => {
                out.push_str(r#"{"standaloneOutcome":{"sideNames":"#);
                write_str_slice(out, side_names);
                out.push_str("}}");
            }
            Self::Question => out.push_str(r#""question""#),
            Self::QuestionOutcome { parent } => {
                out.push_str(r#"{"questionOutcome":{"parent":"#);
                write_json_str(out, parent);
                out.push_str("}}");
            }
        }
    }
}

/// One-byte keyword hints in the order of the jump table at 0x642320.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeTemplateHint {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

impl OutcomeTemplateHint {
    fn as_str(self) -> &'static str {
        match self {
            Self::DateTime => "dateTime",
            Self::Date => "date",
            Self::String => "string",
            Self::ShortString => "shortString",
            Self::HlPerp => "hlPerp",
            Self::UInt => "uInt",
            Self::UDecimal => "uDecimal",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeTemplateEntry {
    pub id: String,
    pub role: OutcomeTemplateRole,
    pub name: String,
    pub description: String,
    /// Pairs in the source map's iteration order (ring or tree, 0x2eb6a40).
    pub keywords: Vec<(String, OutcomeTemplateHint)>,
}

pub fn outcome_templates_json(rows: &[OutcomeTemplateEntry]) -> String {
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"#);
        write_json_str(&mut out, &r.id);
        out.push_str(r#","role":"#);
        r.role.write_json(&mut out);
        out.push_str(r#","name":"#);
        write_json_str(&mut out, &r.name);
        out.push_str(r#","description":"#);
        write_json_str(&mut out, &r.description);
        // 0x2ee2727 writes the field even for an empty map.
        out.push_str(r#","keywords":["#);
        for (j, (key, hint)) in r.keywords.iter().enumerate() {
            if j != 0 {
                out.push(',');
            }
            out.push('[');
            write_json_str(&mut out, key);
            out.push(',');
            write_json_str(&mut out, hint.as_str());
            out.push(']');
        }
        out.push_str("]}");
    }
    out.push(']');
    out
}

// ============================================================================
// 31. Aqav2InterestHistory (`jt[53]`, `0x2efbad0` -> `0x2eb7720` -> `0x2f14150`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aqav2InterestEntry {
    /// Calendar day in Chrono NaiveDate text, as supplied for DailyUserVlmEntry.
    pub date: String,
    pub usdc_supply: String,
    pub effective_rate: String,
    pub interest: String,
    pub active: bool,
}

/// One stored interest day before the #115 projection at 0x2343d20.
/// Supply and interest are integer counts in the selected token's wei.
/// The effective rate is already a binary64 value.
#[derive(Clone, Copy, Debug)]
pub struct Aqav2InterestDay {
    pub date: node115_date_time_display::Date,
    pub usdc_supply_wei: u64,
    pub effective_rate: f64,
    pub interest_wei: u64,
    pub active: bool,
}

/// Project a present day history into the rows consumed by
/// [aqav2_interest_history_json]. The collector at 0x2cfd240 sorts by
/// date and keeps the last value of each day. A missing map remains None
/// at the caller. An empty map produces an empty vector.
pub fn aqav2_interest_rows(wei_decimals: u8, days: &[Aqav2InterestDay]) -> Vec<Aqav2InterestEntry> {
    // The table at 0x7cab68 rounds after each multiplication. The first
    // entry that differs from parsing a decimal power is 10^25.
    let unit = (0..wei_decimals).fold(1.0, |value, _| value * 10.0);
    let mut ordered = std::collections::BTreeMap::new();
    for day in days {
        ordered.insert(day.date.year_ordinal(), day);
    }
    ordered
        .into_values()
        .map(|day| Aqav2InterestEntry {
            date: node115_date_time_display::render_date(day.date)
                .as_str()
                .to_owned(),
            usdc_supply: super::wire_amount(day.usdc_supply_wei as f64 / unit),
            effective_rate: super::wire_amount(day.effective_rate),
            interest: super::wire_amount(day.interest_wei as f64 / unit),
            active: day.active,
        })
        .collect()
}

pub fn aqav2_interest_history_json(rows: Option<&[Aqav2InterestEntry]>) -> String {
    let Some(rows) = rows else {
        return "null".to_string();
    };
    let mut out = String::from("[");
    for (i, r) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        // 0x2eb7720 writes the date through 0x2eac0b0 before the supply record.
        out.push('[');
        write_json_str(&mut out, &r.date);
        out.push_str(r#",{"usdcSupply":"#);
        write_json_str(&mut out, &r.usdc_supply);
        out.push_str(r#","effectiveRate":"#);
        write_json_str(&mut out, &r.effective_rate);
        out.push_str(r#","interest":"#);
        write_json_str(&mut out, &r.interest);
        let _ = write!(out, r#","active":{}}}]"#, r.active);
    }
    out.push(']');
    out
}

// ============================================================================
// 32. UserStarState (`jt[54]`, `0x2f180e0` -> `0x2eb5d00` -> `0x2f181c0`)
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserStarDexState {
    pub is_reduce_only: bool,
    pub is_backstop_liquidator_deposit_allowed: bool,
}

/// `userStarState` (`jt[54]`, `0x2f00880` -> `0x2f180e0` -> `0x2eb5d00` -> `0x2f181c0`).
///
/// In `#115`, `dexToState` is `L1Map<String, Option<UserStarDexState>>`: a `None` value
/// (niche byte `2` at `0x2eb6726` / `0x2eb60f6`) emits `null` (`0x2eb643c`), while `Some`
/// emits `{"isReduceOnly":...,"isBackstopLiquidatorDepositAllowed":...}` (`0x2f181c0`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserStarStateSnapshot {
    pub dex_to_state: Vec<(String, Option<UserStarDexState>)>,
}

impl UserStarStateSnapshot {
    pub fn to_json(&self) -> String {
        user_star_state_json(&self.dex_to_state)
    }
}

pub fn user_star_state_json(entries: &[(String, Option<UserStarDexState>)]) -> String {
    let mut out = String::from(r#"{"dexToState":["#);
    for (i, (dex, state)) in entries.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push('[');
        write_json_str(&mut out, dex);
        out.push(',');
        match state {
            Some(st) => {
                let _ = write!(
                    out,
                    r#"{{"isReduceOnly":{},"isBackstopLiquidatorDepositAllowed":{}}}"#,
                    st.is_reduce_only, st.is_backstop_liquidator_deposit_allowed
                );
            }
            None => out.push_str("null"),
        }
        out.push(']');
    }
    out.push_str("]}");
    out
}

// ============================================================================
// 33 & 34. OpenOrders (`jt[10]`, `0x2efe900` -> `0x2eaeea0` -> `0x2f143b0`)
//          & FrontendOpenOrders (`jt[12]`, `0x2efc340` -> `0x2ead460` -> `0x2f15790`)
// ============================================================================

/// Order side tag matching `0x2ebe5c0` -> `0x2edfcf0` (`0` = `"B"`, `1` = `"A"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OrderSide {
    #[default]
    Buy,
    Sell,
}

impl OrderSide {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Buy => "B",
            Self::Sell => "A",
        }
    }
}

/// Time-in-force tag matching `0x2ec7570` -> `0x2edf080` (jump table `0x641f78`:
/// `0` = `"Alo"`, `1` = `"Ioc"`, `2` = `"Gtc"`, `3` = `"FrontendMarket"`,
/// `4` = `"LiquidationMarket"`; `Option::None` is niche tag `5` -> `null`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderTif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

impl OrderTif {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Alo => "Alo",
            Self::Ioc => "Ioc",
            Self::Gtc => "Gtc",
            Self::FrontendMarket => "FrontendMarket",
            Self::LiquidationMarket => "LiquidationMarket",
        }
    }
}

/// Open order row matching node #115 arm 10 (`0x2f143b0`, `0x58` B).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OpenOrderSnapshot {
    pub coin: String,
    pub side: OrderSide,
    pub limit_px: f64,
    pub sz: f64,
    pub oid: u64,
    pub timestamp: u64,
    pub orig_sz: f64,
    pub reduce_only: bool,
    pub cloid: Option<[u8; 16]>,
}

impl OpenOrderSnapshot {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"coin":"#);
        write_json_str(out, &self.coin);
        let _ = write!(
            out,
            r#","side":"{}","limitPx":"{}","sz":"{}","oid":{},"timestamp":{},"origSz":"{}""#,
            self.side.as_wire_str(),
            super::wire_amount(self.limit_px),
            super::wire_amount(self.sz),
            self.oid,
            self.timestamp,
            super::wire_amount(self.orig_sz),
        );
        if self.reduce_only {
            out.push_str(r#","reduceOnly":true"#);
        }
        if let Some(cloid) = &self.cloid {
            out.push_str(r#","cloid":"#);
            write_0x_cloid(out, cloid);
        }
        out.push('}');
    }
}

pub fn open_orders_json(rows: &[OpenOrderSnapshot]) -> String {
    let mut out = String::from("[");
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        row.write_json(&mut out);
    }
    out.push(']');
    out
}

/// Frontend open order row matching node #115 arm 12 (`0x2f15790`, `0xa8` B).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FrontendOpenOrderSnapshot {
    pub coin: String,
    pub side: OrderSide,
    pub limit_px: f64,
    pub sz: f64,
    pub oid: u64,
    pub timestamp: u64,
    pub trigger_condition: String,
    pub is_trigger: bool,
    pub trigger_px: f64,
    pub children: Vec<FrontendOpenOrderSnapshot>,
    pub is_position_tpsl: bool,
    pub reduce_only: bool,
    pub order_type: String,
    pub orig_sz: f64,
    pub tif: Option<OrderTif>,
    pub cloid: Option<[u8; 16]>,
}

impl FrontendOpenOrderSnapshot {
    /// Projects this row to the arm-10 `openOrders` shape (`#115` `0x2f143b0`).
    pub fn to_open_order(&self) -> OpenOrderSnapshot {
        OpenOrderSnapshot {
            coin: self.coin.clone(),
            side: self.side,
            limit_px: self.limit_px,
            sz: self.sz,
            oid: self.oid,
            timestamp: self.timestamp,
            orig_sz: self.orig_sz,
            reduce_only: self.reduce_only,
            cloid: self.cloid,
        }
    }

    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"coin":"#);
        write_json_str(out, &self.coin);
        let _ = write!(
            out,
            r#","side":"{}","limitPx":"{}","sz":"{}","oid":{},"timestamp":{},"triggerCondition":"#,
            self.side.as_wire_str(),
            super::wire_amount(self.limit_px),
            super::wire_amount(self.sz),
            self.oid,
            self.timestamp,
        );
        write_json_str(out, &self.trigger_condition);
        let _ = write!(
            out,
            r#","isTrigger":{},"triggerPx":"{}","children":["#,
            self.is_trigger,
            super::wire_amount(self.trigger_px),
        );
        for (i, child) in self.children.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            child.write_json(out);
        }
        let _ = write!(
            out,
            r#"],"isPositionTpsl":{},"reduceOnly":{},"orderType":"#,
            self.is_position_tpsl, self.reduce_only,
        );
        write_json_str(out, &self.order_type);
        let _ = write!(
            out,
            r#","origSz":"{}","tif":"#,
            super::wire_amount(self.orig_sz)
        );
        match self.tif {
            Some(tif) => write_json_str(out, tif.as_wire_str()),
            None => out.push_str("null"),
        }
        out.push_str(r#","cloid":"#);
        match &self.cloid {
            Some(cloid) => write_0x_cloid(out, cloid),
            None => out.push_str("null"),
        }
        out.push('}');
    }
}

pub fn frontend_open_orders_json(rows: &[FrontendOpenOrderSnapshot]) -> String {
    let mut out = String::from("[");
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        row.write_json(&mut out);
    }
    out.push(']');
    out
}

// ============================================================================
// 35. ExchangeStatus (`jt[11]`, `0x2eff8a0` -> `0x2f06da0`, drop `0x2f03140`)
// ============================================================================

/// Exchange status payload matching node #115 arm 11 (`0x2f06da0`, `0x20` B).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExchangeStatusSnapshot {
    pub special_statuses: Option<Vec<String>>,
    pub time: u64,
}

fn write_exchange_status(out: &mut String, special_statuses: Option<&[String]>, time: u64) {
    out.push_str(r#"{"specialStatuses":"#);
    match special_statuses {
        Some(items) => write_str_slice(out, items),
        None => out.push_str("null"),
    }
    let _ = write!(out, r#","time":{}}}"#, time);
}

impl ExchangeStatusSnapshot {
    pub fn write_json(&self, out: &mut String) {
        write_exchange_status(out, self.special_statuses.as_deref(), self.time);
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }
}

pub fn exchange_status_json(special_statuses: Option<&[String]>, time: u64) -> String {
    let mut out = String::new();
    write_exchange_status(&mut out, special_statuses, time);
    out
}

// ============================================================================
// 36. PerpDexs (`jt[35]`, `0x2ef5530` -> `0x2eb4e10` -> `0x2f151b0`)
// ============================================================================

/// Inner `hip3Star` sub-deployer permission tag (`#115` `0x2edf260`, tags `0..=7`,
/// inner jump table `0x641fcc`), serialized as `{"hip3Star":"<variant>"}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3StarSubDeployerVariant {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}

impl Hip3StarSubDeployerVariant {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::ModifyApproval => "modifyApproval",
            Self::ModifyBackstopLiquidatorApproval => "modifyBackstopLiquidatorApproval",
            Self::SetReduceOnly => "setReduceOnly",
            Self::Cancel => "cancel",
            Self::CancelAll => "cancelAll",
            Self::Order => "order",
            Self::SendAsset => "sendAsset",
            Self::SetOracle => "setOracle",
        }
    }
}

/// Sub-deployer permission variant (`#115` `0x2edf260`, 23 tags `0..=22`:
/// `0..=7` emit `{"hip3Star":"..."}` via inner jump table `0x641fcc`;
/// `8..=22` emit plain JSON strings via outer jump table `0x641f8c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SubDeployerVariant {
    Hip3Star(Hip3StarSubDeployerVariant),
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
}

impl SubDeployerVariant {
    pub fn write_json(self, out: &mut String) {
        match self {
            Self::Hip3Star(inner) => {
                out.push_str(r#"{"hip3Star":""#);
                out.push_str(inner.as_wire_str());
                out.push_str(r#""}"#);
            }
            Self::RegisterAsset => out.push_str(r#""registerAsset""#),
            Self::SetOracle => out.push_str(r#""setOracle""#),
            Self::InsertMarginTable => out.push_str(r#""insertMarginTable""#),
            Self::SetFeeRecipient => out.push_str(r#""setFeeRecipient""#),
            Self::HaltTrading => out.push_str(r#""haltTrading""#),
            Self::SetMarginTableIds => out.push_str(r#""setMarginTableIds""#),
            Self::SetOpenInterestCaps => out.push_str(r#""setOpenInterestCaps""#),
            Self::SetFundingMultipliers => out.push_str(r#""setFundingMultipliers""#),
            Self::SetMarginModes => out.push_str(r#""setMarginModes""#),
            Self::SetDeployerFees => out.push_str(r#""setDeployerFees""#),
            Self::SetFundingInterestRates => out.push_str(r#""setFundingInterestRates""#),
            Self::DisableDex => out.push_str(r#""disableDex""#),
            Self::SetPerpAnnotation => out.push_str(r#""setPerpAnnotation""#),
            Self::MigrateDexQuoteToken => out.push_str(r#""migrateDexQuoteToken""#),
            Self::SetFundingClamps => out.push_str(r#""setFundingClamps""#),
        }
    }
}

/// Perpetual DEX schema row matching node #115 arm 35 (`0x2f151b0`, `0x110` B).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerpDexSnapshot {
    pub name: String,
    pub full_name: String,
    pub deployer: [u8; 20],
    pub oracle_updater: Option<[u8; 20]>,
    pub fee_recipient: Option<[u8; 20]>,
    pub asset_to_streaming_oi_cap: Vec<(String, f64)>,
    pub sub_deployers: Vec<(SubDeployerVariant, std::collections::BTreeSet<[u8; 20]>)>,
    pub asset_to_funding_multiplier: Vec<(String, f64)>,
    pub asset_to_funding_interest_rate: Vec<(String, f64)>,
    pub asset_to_funding_clamp: Vec<(String, f64)>,
}

impl PerpDexSnapshot {
    pub fn write_json(&self, out: &mut String) {
        out.push_str(r#"{"name":"#);
        write_json_str(out, &self.name);
        out.push_str(r#","fullName":"#);
        write_json_str(out, &self.full_name);
        out.push_str(r#","deployer":"#);
        write_0x_addr(out, &self.deployer);
        out.push_str(r#","oracleUpdater":"#);
        write_opt_0x_addr(out, self.oracle_updater.as_ref());
        out.push_str(r#","feeRecipient":"#);
        write_opt_0x_addr(out, self.fee_recipient.as_ref());
        out.push_str(r#","assetToStreamingOiCap":"#);
        write_str_f64_pairs(out, &self.asset_to_streaming_oi_cap);
        out.push_str(r#","subDeployers":["#);
        for (i, (variant, addrs)) in self.sub_deployers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push('[');
            variant.write_json(out);
            out.push(',');
            write_addr_set(out, addrs);
            out.push(']');
        }
        out.push_str(r#"],"assetToFundingMultiplier":"#);
        write_str_f64_pairs(out, &self.asset_to_funding_multiplier);
        out.push_str(r#","assetToFundingInterestRate":"#);
        write_str_f64_pairs(out, &self.asset_to_funding_interest_rate);
        out.push_str(r#","assetToFundingClamp":"#);
        write_str_f64_pairs(out, &self.asset_to_funding_clamp);
        out.push('}');
    }
}

pub fn perp_dexs_json(rows: &[Option<PerpDexSnapshot>]) -> String {
    let mut out = String::from("[");
    for (i, opt) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        match opt {
            Some(row) => row.write_json(&mut out),
            None => out.push_str("null"),
        }
    }
    out.push(']');
    out
}

// ============================================================================
// 37. LeadingVaults (`jt[17]`, `0x2efa530` -> `0x2eb4cf0` -> `0x2ed8b10`)
// ============================================================================

/// Leading vault row matching node #115 arm 17 (`0x2ed8b10`, `0x30` B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeadingVaultEntry {
    pub address: [u8; 20],
    pub name: String,
}

pub fn leading_vaults_json(rows: &[LeadingVaultEntry]) -> String {
    let mut out = String::from("[");
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"address":"#);
        write_0x_addr(&mut out, &row.address);
        out.push_str(r#","name":"#);
        write_json_str(&mut out, &row.name);
        out.push('}');
    }
    out.push(']');
    out
}

// ============================================================================
// 38. ExtraAgents (`jt[18]`, `0x2efb080` -> `0x2eb9ac0` -> `0x2ed7770`)
// ============================================================================

/// Extra agent row matching node #115 arm 18 (`0x2ed7770`, `0x40` B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraAgentEntry {
    pub name: String,
    pub address: [u8; 20],
    pub valid_until: Option<u64>,
}

pub fn extra_agents_json(rows: &[ExtraAgentEntry]) -> String {
    let mut out = String::from("[");
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(r#"{"name":"#);
        write_json_str(&mut out, &row.name);
        out.push_str(r#","address":"#);
        write_0x_addr(&mut out, &row.address);
        out.push_str(r#","validUntil":"#);
        match row.valid_until {
            Some(ms) => {
                let _ = write!(out, "{ms}");
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod borrow_lend_user_state_default_tests {
    use super::*;

    #[test]
    fn default_is_the_healthy_no_position_reply() {
        assert_eq!(
            BorrowLendUserStateSnapshot::default().to_json(),
            r#"{"tokenToState":[],"health":"healthy","healthFactor":null}"#
        );
    }
}
