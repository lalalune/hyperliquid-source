//! Arm 24 after name lookup (0x2c509b0). Maps here are the logical contents
//! of the native ring/tree variants. Book data is read at the time of the update.

use super::{MarkAverage, Moment, PerpBook, ReferenceContext, Update};
use crate::selection::DispatchError::{self, InvalidReference, InvalidRows, Rejected};
use action_wire::Address;
use l1_shared::decimal_scaler::{decimal_from_f64, scale_perp_w4, Decimal96};
pub use node115_price_list_retain::Diagnostic;
use node115_price_list_retain::{CapContext, Message, Price, Sizes, Stop};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceKey {
    UsdtUsdc,
    Native,
    Spot(usize),
    Mark(usize),
    ExternalPerp(usize),
}

/// A 56-byte native value in the outer price map. Only the inner map and
/// initialization of its three following words are projected here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    pub validators: BTreeMap<Address, (Moment, u64)>,
    pub period_ms: u64,
    pub bucket: u64,
    pub trailing_word: u64,
}

impl Series {
    fn new(now: Moment) -> Self {
        // 0x3f18a49 selects three seconds for 0x36738e0. The initial
        // bucket cannot precede the end of the first 365 days.
        let (days, seconds, nanos) = now.parts();
        let ms = (i64::from(days) - 719_163) * 86_400_000
            + i64::from(seconds) * 1_000
            + i64::from(nanos / 1_000_000);
        Self {
            validators: BTreeMap::new(),
            period_ms: 3_000,
            bucket: ms.max(31_536_000_000) as u64 / 3_000,
            trailing_word: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SpotBook {
    /// First signed key in each side at the spot row's +0xa8 and +0xc8.
    /// An empty side projects to zero.
    pub sides: [i64; 2],
    pub quote_wei_decimals: u8,
    pub base_size_decimals: u8,
}

impl SpotBook {
    fn midpoint(self) -> Result<Option<Decimal96>, DispatchError> {
        let [a, b] = self.sides.map(i64::unsigned_abs);
        if a == 0 || b == 0 {
            return Ok(None);
        }
        // 0x2c50c6e averages before conversion, even at i64::MIN.
        let mid = (a & b) + ((a ^ b) >> 1);
        let exponent = self
            .quote_wei_decimals
            .checked_sub(self.base_size_decimals)
            .ok_or(InvalidReference(0x49))?;
        // All 256 entries at 0x5ed748 are successive binary64 multiplications.
        let divisor = (0..exponent).fold(1.0, |x, _| x * 10.0);
        Ok(decimal_from_f64(mid as f64 / divisor).ok())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MarketInputs {
    pub size_decimals: u8,
    /// Stored size in +0xf0, zero on a miss.
    pub size: i64,
    /// Selected qword at +0x118 in the 288-byte order book row.
    pub book_total: i64,
    /// Price used by 0x37c1160 on a missing retained mark.
    pub previous_mark: u64,
    /// Timestamp at +0x10 and price at +0 of the 96-byte oracle row.
    pub previous_oracle: Option<(Moment, u64)>,
    pub premium: Option<MarkAverage>,
    pub book_average: Option<MarkAverage>,
}

#[derive(Debug, Default)]
pub struct PriceInputs {
    /// Clearinghouse market vector in position order.
    pub markets: Vec<MarketInputs>,
    /// Selected exchange book vector. It has a separate native length.
    pub perp_books: Vec<PerpBook>,
    /// Entries in the selected exchange book's +0x168 set are removed
    /// from both submitted maps before any spot replacements.
    pub excluded: BTreeSet<usize>,
    /// The +0x258 mapping, projected with the referenced spot rows.
    pub spot_books: BTreeMap<usize, SpotBook>,
    /// Clearinghouse +0x4c8 skips marks and missing spot and mark warnings.
    pub suppress_missing: BTreeSet<usize>,
    /// +0x378, +0x408 and +0x478 respectively. The minimum signed word
    /// at +0x378 bypasses both the policy check and the aggregate check.
    pub cap_word: i64,
    pub policy_word: i64,
    pub total_cap: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReferenceResult {
    /// The tag-12 payload, kept in native append order.
    pub warnings: Vec<String>,
    /// Separate requests to the diagnostic sink. They are not reply strings.
    pub diagnostics: Vec<Diagnostic>,
}

pub(super) type Prices = BTreeMap<usize, u64>;

fn mapped_asset(asset: usize) -> u32 {
    match asset {
        0..=9_999 => asset as u32,
        10_000..=99_899_999 => (asset + 100_000) as u32,
        _ => u32::MAX,
    }
}

fn missing(asset: u32, kind: &str) -> String {
    format!("Missing price, keeping old reference price asset={asset} oracle_kind={kind}")
}

const KINDS: [&str; 3] = ["Spot", "Mark", "ExternalPerp"];

impl PriceInputs {
    fn convert(
        &self,
        base: usize,
        rows: BTreeMap<usize, Decimal96>,
        label: &str,
        warnings: &mut Vec<String>,
    ) -> Result<Prices, DispatchError> {
        let mut prices = Prices::new();
        for (key, decimal) in rows {
            let position = key
                .checked_sub(base)
                .filter(|&p| p < 10_000)
                .ok_or(InvalidReference(0x50))?;
            let decimals = self
                .markets
                .get(position)
                .ok_or(InvalidReference(0x10))?
                .size_decimals;
            // 0x366c160 turns each conversion failure into a warning and
            // a zero sentinel. Only nonzero successes enter the output map.
            match scale_perp_w4(decimal, decimals).ok_or(InvalidReference(0x1d))? {
                Ok(value) => {
                    prices.insert(key, value);
                }
                Err(_) => warnings.push(format!(
                    "Invalid {label} price asset={} error=Error converting float to price",
                    mapped_asset(key)
                )),
            }
        }
        Ok(prices)
    }

    fn retain(
        &self,
        base: usize,
        lists: &mut [Vec<Price>; 3],
        result: &mut ReferenceResult,
    ) -> Result<(), DispatchError> {
        let mut sizes = BTreeMap::new();
        let mut totals = Vec::with_capacity(self.markets.len());
        for (position, market) in self.markets.iter().enumerate() {
            sizes.insert((base + position) as u64, market.size);
            totals.push(market.book_total);
        }
        let mut cap = CapContext {
            sizes: Sizes::Tree(&sizes),
            book_totals: Some(&totals),
            cap_word: self.cap_word,
        };
        let mut messages = Vec::new();
        // Diagnostic returns are assumed to preserve exchange state.
        cap.retain(lists, 1, &mut messages, |request, _| {
            result.diagnostics.push(request)
        })
        .map_err(|error| match error {
            Stop::BookIndex(_) => InvalidReference(0x10),
            Stop::NegativeBookTotal(_) => InvalidReference(0x118),
        })?;
        for message in messages {
            result.warnings.push(match message {
                Message::Cap {mapped_asset,selector,open_interest} => {
                    let kind=KINDS[selector as usize];
                    format!("Asset open interest exceeded cap asset={mapped_asset} kind={kind}, oi={open_interest}")
                },
                Message::MissingPrice { mapped_asset,selector,.. } => missing(mapped_asset,KINDS[selector as usize]),
            });
        }
        if self.cap_word == i64::MIN {
            return Ok(());
        }
        // 0x37c0fd0 uses retained marks, falls back to the stored price
        // for every other market and uses only the stored size here.
        let marks = &mut lists[1];
        let mut iter = marks.iter().peekable();
        let total = self
            .markets
            .iter()
            .enumerate()
            .try_fold(0i64, |sum, (position, market)| {
                let key = (base + position) as u64;
                let price = match iter.next_if(|price| price.asset == key) {
                    Some(price) => price.multiplier,
                    None => i64::try_from(market.previous_mark).ok()?,
                };
                sum.checked_add(price.checked_mul(market.size)?)
            });
        if let Some(value) = total {
            if self.total_cap < 0 {
                return Err(InvalidReference(0x478));
            }
            // Native comparison truncates only after multiplying by 0.1.
            if (value as f64 * 0.1) as i64 <= self.total_cap {
                return Ok(());
            }
            result.warnings.push(format!("Total open interest exceeded 10x of total open interest cap: total_open_interest={} total_open_interest_cap={}",value as f64/1_000_000.0,self.total_cap as f64/1_000_000.0));
        }
        // On arithmetic failure the same clear runs without the total warning.
        for price in marks.drain(..) {
            result
                .warnings
                .push(missing(mapped_asset(price.asset as usize), "Mark"));
        }
        Ok(())
    }
}

impl ReferenceContext {
    /// Consume an admitted update against a single book snapshot.
    /// Complete both conversions, mark calculation and retention before writing.
    pub fn apply(
        &mut self,
        mut update: Update,
        inputs: &PriceInputs,
        counters: &mut BTreeMap<Address, u64>,
    ) -> Result<ReferenceResult, DispatchError> {
        if self.names.len() != inputs.markets.len() || self.names.len() > 10_000 {
            return Err(InvalidRows);
        }
        let base = self
            .dex_index
            .checked_mul(10_000)
            .ok_or(InvalidReference(0x50))?;
        base.checked_add(self.names.len().saturating_sub(1))
            .ok_or(InvalidReference(0x50))?;
        let [mut first, mut second] = std::mem::take(&mut update.prices);
        for map in [&mut first, &mut second] {
            map.retain(|key, _| !inputs.excluded.contains(key));
        }
        for (&key, book) in &inputs.spot_books {
            // 0x2c50c1d removes the submitted price even for an empty side.
            first.remove(&key);
            if let Some(decimal) = book.midpoint()? {
                first.insert(key, decimal);
            }
        }
        if inputs.cap_word != i64::MIN && inputs.policy_word == i64::MIN + 1 {
            return Err(Rejected(0x156));
        }
        let mut result = ReferenceResult {
            warnings: Vec::new(),
            diagnostics: Vec::new(),
        };
        let spot = inputs.convert(base, first, "oracle", &mut result.warnings)?;
        let external = inputs.convert(base, second, "external perp", &mut result.warnings)?;
        let mark = inputs.marks(base, update.now, &spot, &external)?;
        let mut lists: [Vec<Price>; 3] = Default::default();
        for index in 0..inputs.markets.len() {
            let asset = base + index;
            for (kind, prices) in [&spot, &mark, &external].into_iter().enumerate() {
                if let Some(&price) = prices.get(&asset) {
                    lists[kind].push(Price {
                        asset: asset as u64,
                        multiplier: price as i64,
                    });
                }
            }
            if !inputs.suppress_missing.contains(&asset) {
                if !spot.contains_key(&asset) {
                    result.warnings.push(missing(mapped_asset(asset), "Spot"));
                }
                if !mark.contains_key(&asset) {
                    result.warnings.push(missing(mapped_asset(asset), "Mark"));
                }
            }
        }
        inputs.retain(base, &mut lists, &mut result)?;
        // 0x2cf9c20 extends the existing two scalar keys with the three
        // vectors. 0x366f430 stores the original signer in each inner map.
        let mut write = |key, price| {
            self.submissions
                .entry(key)
                .or_insert_with(|| Series::new(update.now))
                .validators
                .insert(update.original, (update.now, price));
        };
        for (key, price) in [ReferenceKey::UsdtUsdc, ReferenceKey::Native]
            .into_iter()
            .zip(update.scalars)
        {
            if let Some(value) = price {
                write(key, value);
            }
        }
        for (kind, rows) in [
            ReferenceKey::Spot,
            ReferenceKey::Mark,
            ReferenceKey::ExternalPerp,
        ]
        .into_iter()
        .zip(lists)
        {
            for row in rows {
                write(kind(row.asset as usize), row.multiplier as u64);
            }
        }
        self.finish(update, counters);
        Ok(result)
    }
}
