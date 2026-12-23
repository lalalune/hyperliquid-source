//! Serialize selected spot account values after lookup and numeric formatting.
use std::collections::BTreeMap;
use std::io::{self, Write};

/// Display numbers are the decimal strings already produced by the caller.
#[derive(Default)]
pub struct Balance<'a> {
    pub coin: &'a str,
    pub token: Option<u64>,
    pub total: &'a str,
    pub hold: &'a str,
    pub entry_ntl: &'a str,
    pub spot_hold: Option<&'a str>,
    pub ltv: Option<&'a str>,
    pub borrowed: Option<&'a str>,
    pub supplied: Option<&'a str>,
}

pub struct EvmEscrow<'a> {
    pub coin: &'a str,
    pub token: u64,
    pub total: &'a str,
}

pub type TokenValues<'a> = BTreeMap<u64, &'a str>;

#[derive(Default)]
pub struct SpotState<'a> {
    pub portfolio_margin_enabled: bool,
    pub balances: &'a [Balance<'a>],
    pub evm_escrows: &'a [EvmEscrow<'a>],
    pub portfolio_margin_ratio: Option<&'a str>,
    pub token_to_portfolio_borrow_ratio: Option<&'a TokenValues<'a>>,
    pub token_to_portfolio_supply_ratio: Option<&'a TokenValues<'a>>,
    pub token_to_available_after_maintenance: Option<&'a TokenValues<'a>>,
}

// Emit UTF-8 runs verbatim and escape JSON string delimiters and controls.
fn string(out: &mut impl Write, value: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    let bytes = value.as_bytes();
    let mut start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        let escaped: &[u8] = match byte {
            b'"' => br#"\""#,
            b'\\' => br"\\",
            8 => br"\b",
            9 => br"\t",
            10 => br"\n",
            12 => br"\f",
            13 => br"\r",
            0..=31 => b"",
            _ => continue,
        };
        out.write_all(&bytes[start..i])?;
        if escaped.is_empty() {
            write!(out, "\\u{byte:04x}")?;
        } else {
            out.write_all(escaped)?;
        }
        start = i + 1;
    }
    out.write_all(&bytes[start..])?;
    out.write_all(b"\"")
}

fn array<W: Write, T>(
    out: &mut W,
    items: impl IntoIterator<Item = T>,
    mut item: impl FnMut(&mut W, T) -> io::Result<()>,
) -> io::Result<()> {
    out.write_all(b"[")?;
    for (i, value) in items.into_iter().enumerate() {
        if i != 0 {
            out.write_all(b",")?;
        }
        item(out, value)?;
    }
    out.write_all(b"]")
}

fn balance(out: &mut impl Write, row: &Balance<'_>) -> io::Result<()> {
    out.write_all(br#"{"coin":"#)?;
    string(out, row.coin)?;
    if let Some(token) = row.token {
        write!(out, ",\"token\":{token}")?;
    }
    for (name, value) in [
        ("total", Some(row.total)),
        ("hold", Some(row.hold)),
        ("entryNtl", Some(row.entry_ntl)),
        ("spotHold", row.spot_hold),
        ("ltv", row.ltv),
        ("borrowed", row.borrowed),
        ("supplied", row.supplied),
    ] {
        if let Some(value) = value {
            write!(out, ",\"{name}\":")?;
            string(out, value)?;
        }
    }
    out.write_all(b"}")
}

/// Emit the node #115 JSON shape. Balance and escrow rows retain input order.
/// A present empty token map is emitted as an empty array. A missing map is omitted.
pub fn write_spot_state(out: &mut impl Write, state: &SpotState<'_>) -> io::Result<()> {
    out.write_all(b"{")?;
    if state.portfolio_margin_enabled {
        out.write_all(br#""portfolioMarginEnabled":true,"#)?;
    }
    out.write_all(br#""balances":"#)?;
    array(out, state.balances, balance)?;
    if !state.evm_escrows.is_empty() {
        out.write_all(br#","evmEscrows":"#)?;
        array(out, state.evm_escrows, |out, escrow| {
            out.write_all(br#"{"coin":"#)?;
            string(out, escrow.coin)?;
            write!(out, ",\"token\":{},\"total\":", escrow.token)?;
            string(out, escrow.total)?;
            out.write_all(b"}")
        })?;
    }
    if let Some(value) = state.portfolio_margin_ratio {
        out.write_all(br#","portfolioMarginRatio":"#)?;
        string(out, value)?;
    }
    for (name, values) in [
        (
            "tokenToPortfolioBorrowRatio",
            state.token_to_portfolio_borrow_ratio,
        ),
        (
            "tokenToPortfolioSupplyRatio",
            state.token_to_portfolio_supply_ratio,
        ),
        (
            "tokenToAvailableAfterMaintenance",
            state.token_to_available_after_maintenance,
        ),
    ] {
        if let Some(values) = values {
            write!(out, ",\"{name}\":")?;
            array(out, values, |out, (token, value)| {
                write!(out, "[{token},")?;
                string(out, value)?;
                out.write_all(b"]")
            })?;
        }
    }
    out.write_all(b"}")
}

/// Owned form of [`SpotState`] for stored replies, such as the `spotState` that the #115
/// `subAccounts` and `subAccounts2` row writers nest (`0x2f16000` -> `0x2f0eb30`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotStateReply {
    pub portfolio_margin_enabled: bool,
    pub balances: Vec<BalanceReply>,
    pub evm_escrows: Vec<EvmEscrowReply>,
    pub portfolio_margin_ratio: Option<String>,
    pub token_to_portfolio_borrow_ratio: Option<BTreeMap<u64, String>>,
    pub token_to_portfolio_supply_ratio: Option<BTreeMap<u64, String>>,
    pub token_to_available_after_maintenance: Option<BTreeMap<u64, String>>,
}

/// Owned form of [`Balance`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BalanceReply {
    pub coin: String,
    pub token: Option<u64>,
    pub total: String,
    pub hold: String,
    pub entry_ntl: String,
    pub spot_hold: Option<String>,
    pub ltv: Option<String>,
    pub borrowed: Option<String>,
    pub supplied: Option<String>,
}

/// Owned form of [`EvmEscrow`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmEscrowReply {
    pub coin: String,
    pub token: u64,
    pub total: String,
}

fn borrow_values(values: &Option<BTreeMap<u64, String>>) -> Option<TokenValues<'_>> {
    values
        .as_ref()
        .map(|m| m.iter().map(|(k, v)| (*k, v.as_str())).collect())
}

impl SpotStateReply {
    /// The same reply with every portfolio-margin field removed, for a
    /// `spotClearinghouseState` request carrying `ignorePortfolioMargin: true`:
    /// no `portfolioMarginEnabled`/`portfolioMarginRatio`, no
    /// `tokenToPortfolio*`/`tokenToAvailableAfterMaintenance` maps, and no
    /// per-balance `ltv`/`borrowed`/`supplied`. Plain balances, holds,
    /// entry notionals, and EVM escrows are unchanged.
    pub fn without_portfolio_margin(&self) -> Self {
        Self {
            portfolio_margin_enabled: false,
            balances: self
                .balances
                .iter()
                .map(|b| BalanceReply {
                    ltv: None,
                    borrowed: None,
                    supplied: None,
                    ..b.clone()
                })
                .collect(),
            evm_escrows: self.evm_escrows.clone(),
            portfolio_margin_ratio: None,
            token_to_portfolio_borrow_ratio: None,
            token_to_portfolio_supply_ratio: None,
            token_to_available_after_maintenance: None,
        }
    }

    /// The reply bytes, through [`write_spot_state`].
    pub fn to_json(&self) -> String {
        let balances: Vec<Balance<'_>> = self
            .balances
            .iter()
            .map(|b| Balance {
                coin: &b.coin,
                token: b.token,
                total: &b.total,
                hold: &b.hold,
                entry_ntl: &b.entry_ntl,
                spot_hold: b.spot_hold.as_deref(),
                ltv: b.ltv.as_deref(),
                borrowed: b.borrowed.as_deref(),
                supplied: b.supplied.as_deref(),
            })
            .collect();
        let evm_escrows: Vec<EvmEscrow<'_>> = self
            .evm_escrows
            .iter()
            .map(|e| EvmEscrow {
                coin: &e.coin,
                token: e.token,
                total: &e.total,
            })
            .collect();
        let borrow = borrow_values(&self.token_to_portfolio_borrow_ratio);
        let supply = borrow_values(&self.token_to_portfolio_supply_ratio);
        let available = borrow_values(&self.token_to_available_after_maintenance);
        let state = SpotState {
            portfolio_margin_enabled: self.portfolio_margin_enabled,
            balances: &balances,
            evm_escrows: &evm_escrows,
            portfolio_margin_ratio: self.portfolio_margin_ratio.as_deref(),
            token_to_portfolio_borrow_ratio: borrow.as_ref(),
            token_to_portfolio_supply_ratio: supply.as_ref(),
            token_to_available_after_maintenance: available.as_ref(),
        };
        let mut out = Vec::new();
        write_spot_state(&mut out, &state).expect("writing to a Vec cannot fail");
        String::from_utf8(out).expect("the spot writer emits UTF-8")
    }
}
