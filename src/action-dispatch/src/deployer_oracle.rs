//! Prices set by the deployer of a HIP-3 DEX: raw 2 (`setOracle`) of
//! `perpDeploy`, body `0x2c48da7` of the dispatcher `0x2c47660`, on a DEX
//! without users and with empty books.
//!
//! Evidence: `research/work-items/RE-007-i3920-set-oracle`. The caller checks
//! the name of the DEX, the permission of the signer and the Star state.

use std::collections::BTreeMap;

use clearinghouse::oracle_write::{
    Guard, IssueWindow, PerpMeta, PriceNote, PriceRow, Stamp, Update, display_asset, write_prices,
};
use l1_shared::decimal_scaler::{Decimal96, decimal_from_f64, scale_perp_w4};
use rust_decimal::Decimal;

use crate::selection::{DispatchError, HandlerContext};

/// Most entries of the oracle and the external map and of the list of mark
/// maps (`0x2c47d63`, `0x2c47dc0`, `0x2c47ea7`) and of each mark map.
pub const MAX_ENTRIES: usize = 10_000;
/// `0x4527c26`.
pub const MAX_MARKS: usize = 2;
/// Time between two updates of a DEX (`0x2bf2f95`).
pub const MIN_INTERVAL_MS: u64 = 2_500;
const MAX_TEXT: usize = 100;

type Texts = BTreeMap<String, String>;

/// The three price inputs, by coin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Submitted {
    pub oracle: Texts,
    pub marks: Vec<Texts>,
    pub external: Texts,
}

impl Submitted {
    /// The coins of all maps, in the order in which they are looked up after
    /// the permission (`0x2c485d0`): each must be an asset of the DEX.
    pub fn coins(&self) -> impl Iterator<Item = &str> {
        let maps = [&self.oracle, &self.external]
            .into_iter()
            .chain(&self.marks);
        maps.flat_map(|map| map.keys()).map(String::as_str)
    }

    /// The first count check, before the permission of the signer.
    pub fn counts_allowed(&self) -> bool {
        self.oracle.len() <= MAX_ENTRIES
            && self.external.len() <= MAX_ENTRIES
            && self.marks.len() <= MAX_ENTRIES
            && self.marks.iter().all(|mark| mark.len() <= MAX_ENTRIES)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Market<'a> {
    pub name: &'a [u8],
    pub size_decimals: u8,
    /// Word +0x108 of the book row. The price of the book without orders.
    pub last_trade: u64,
    /// In the set at row +0x4c8.
    pub halted: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Dex<'a> {
    pub index: u64,
    /// Row +0x470.
    pub daily_px_range: u64,
    pub markets: &'a [Market<'a>],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Tag(u16),
    /// Status 0xf0 with this text.
    Text(String),
}

impl Refusal {
    pub fn tag(&self) -> u16 {
        match self {
            Self::Tag(tag) => *tag,
            Self::Text(_) => 0xf0,
        }
    }
}

fn refusal(error: DispatchError) -> Refusal {
    Refusal::Tag(match error {
        DispatchError::Rejected(tag) => tag,
        _ => 0xb0,
    })
}

fn wide(value: Decimal96) -> Option<Decimal> {
    let mantissa = i128::try_from(value.mantissa).ok()?;
    let mantissa = if value.negative { -mantissa } else { mantissa };
    Decimal::try_from_i128_with_scale(mantissa, value.scale.into()).ok()
}

fn narrow(value: Decimal) -> Decimal96 {
    Decimal96 {
        negative: value.is_sign_negative(),
        scale: value.scale() as u8,
        mantissa: value.mantissa().unsigned_abs(),
    }
}

impl Dex<'_> {
    fn asset(&self, index: usize) -> u64 {
        self.index * 10_000 + index as u64
    }

    /// `0x4528e00`: coins in the order of the map, each with its text.
    fn parse(&self, texts: &Texts) -> Result<Vec<Option<Decimal96>>, Refusal> {
        let mut prices = vec![None; self.markets.len()];
        for (coin, text) in texts {
            let found = self.markets.iter().position(|m| m.name == coin.as_bytes());
            let index = found.ok_or(Refusal::Tag(0x68))?;
            if text.len() > MAX_TEXT {
                return Err(Refusal::Tag(0x158));
            }
            prices[index] = Some(HandlerContext::decimal(text).map_err(refusal)?);
        }
        Ok(prices)
    }

    /// `0x4527c00`: the median of the submitted marks and the book price.
    fn mark(&self, index: usize, marks: &[Vec<Option<Decimal96>>]) -> Result<Decimal96, Refusal> {
        let market = &self.markets[index];
        let scale = 10f64.powi(6 - i32::from(market.size_decimals));
        let book = decimal_from_f64(market.last_trade as f64 / scale).map_err(Refusal::Tag)?;
        let submitted = marks.iter().filter_map(|mark| mark[index]);
        let values: Option<Vec<_>> = submitted.chain([book]).map(wide).collect();
        let mut values = values.ok_or(Refusal::Tag(0xb0))?;
        values.sort();
        let middle = values.len() / 2;
        if values.len() % 2 == 1 {
            return Ok(narrow(values[middle]));
        }
        let sum = values[middle - 1].checked_add(values[middle]);
        let mean = sum.and_then(|sum| sum.checked_div(Decimal::TWO));
        let asset = self.asset(index);
        mean.map(narrow)
            .ok_or_else(|| Refusal::Text(format!("invalid mark pxs Perp({asset})")))
    }
}

fn note(note: PriceNote) -> String {
    const KINDS: [&str; 3] = ["Spot", "Mark", "ExternalPerp"];
    match note {
        PriceNote::MovedTooFar {
            asset,
            kind,
            previous,
            new,
            daily,
        } => format!(
            "Price moved too far asset={asset} kind={} previous_price={previous} \
             new_price={new} daily_price={daily}",
            KINDS[usize::from(kind)]
        ),
        PriceNote::Clamped {
            asset,
            kind,
            previous,
            new,
            clamped,
            daily,
        } => format!(
            "Price moved too far, new price is clamped asset={asset} kind={} \
             previous_price={previous} new_price={new} clamped_price={clamped} daily_price={daily}",
            KINDS[usize::from(kind)]
        ),
    }
}

/// Write the prices to the oracle rows of the DEX and return the warnings of
/// the reply. `too_soon` tells whether the last update is less than
/// [`MIN_INTERVAL_MS`] ago. A refusal changes nothing.
pub fn set_oracle(
    dex: &Dex<'_>,
    rows: &mut [PriceRow],
    submitted: &Submitted,
    stamp: Stamp,
    too_soon: bool,
) -> Result<Vec<String>, Refusal> {
    let oracle = dex.parse(&submitted.oracle)?;
    let external = dex.parse(&submitted.external)?;
    let mut markets = dex.markets.iter().zip(&external);
    if markets.any(|(market, price)| !market.halted && price.is_none()) {
        return Err(Refusal::Text("externalPerpPxs missing perp".into()));
    }
    if submitted.marks.len() > MAX_MARKS {
        return Err(Refusal::Text("too many mark px inputs".into()));
    }
    let marks: Result<Vec<_>, _> = submitted.marks.iter().map(|mark| dex.parse(mark)).collect();
    let marks = marks?;
    let mark: Result<Vec<_>, _> = (0..dex.markets.len())
        .map(|i| dex.mark(i, &marks))
        .collect();
    let mark = mark?;

    // 0x366df10
    let mut warnings = Vec::new();
    let mut lists: [Vec<(u64, u64)>; 3] = Default::default();
    for (index, market) in dex.markets.iter().enumerate() {
        let asset = dex.asset(index);
        let shown = display_asset(asset);
        let missing = |kind| {
            let text = "Missing price, keeping old oracle price";
            (!market.halted).then(|| format!("{text} asset={shown} oracle_kind={kind}"))
        };
        let inputs = [
            (oracle[index], "oracle", missing("Spot")),
            (Some(mark[index]), "oracle", missing("Mark")),
            (external[index], "external perp", None),
        ];
        for (list, (input, label, missing)) in lists.iter_mut().zip(inputs) {
            match input.map(|price| scale_perp_w4(price, market.size_decimals)) {
                Some(Some(Ok(value))) => {
                    list.push((asset, value));
                    continue;
                }
                Some(Some(Err(_))) => warnings.push(format!(
                    "Invalid {label} price asset={shown} error=Error converting float to price"
                )),
                Some(None) => return Err(Refusal::Tag(0xb0)),
                None => {}
            }
            warnings.extend(missing);
        }
    }
    if too_soon {
        return Err(Refusal::Tag(0x7c));
    }

    let decimals: Vec<_> = dex.markets.iter().map(|m| m.size_decimals).collect();
    let update = Update {
        lists: lists.each_ref().map(Vec::as_slice),
        guard: &Guard::Checked {
            factor: dex.daily_px_range,
            exempt: None,
        },
        mark_override: &[],
        meta: PerpMeta {
            dex: dex.index,
            sz_decimals: &decimals,
        },
        time: stamp,
        pending_messages: warnings.len(),
    };
    // Only a DEX without a guard keeps the times of its messages.
    let mut window = IssueWindow {
        first: [0; 3],
        last: [0; 3],
    };
    let written = write_prices(rows, &mut window, &update, |_, _, price| price)
        .map_err(|_| Refusal::Tag(0xb0))?;
    warnings.extend(written.notes.into_iter().map(note));
    Ok(warnings)
}
