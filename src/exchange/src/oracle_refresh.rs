//! The start of the periodic borrow-lend step of node #115, `0x2be79b4..0x2be7b76` of `0x2bdf8f0`:
//! whether the step is due, and `0x369a480`, which accrues interest and sets the oracle prices.

use std::collections::BTreeMap;

use action_wire::eip712::ChainSelector;
use l1_shared::decimal_scaler::{decimal_from_f64, scale_decimal_to_u64, ScalerMode};
use node115_assets::meta::MetaError;
use node115_assets::{Pdi, PerpAsset, PerpMeta, Px};
use node115_element_builder::Reserve;

use crate::backstop_withdrawal::accrue;
use crate::bole_reserve::clock_millis;
use crate::reserve_vote::SpotView;

/// The step runs once in each interval of the Unix clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepClock {
    /// `+0x718`. The target panics if it is zero, and so does [`Self::due`].
    pub interval_ms: u64,
    /// `+0x720`: the number of the last interval with a step.
    pub last: u64,
}

impl StepClock {
    /// `0x2be79b4..0x2be7ab5`.
    pub fn due(&mut self, now: [u32; 3]) -> bool {
        let current = clock_millis(now) / self.interval_ms;
        let due = current > self.last;
        if due {
            self.last = current;
        }
        due
    }
}

/// Raw prices of a perp: `+0x00` and `+0x20` of its 0x60-byte row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerpPrices {
    pub oracle: u64,
    pub mark: u64,
}

/// What the refresh reads besides the reserves.
pub struct PriceSources<'a> {
    pub chain: ChainSelector,
    pub spot: &'a SpotView<'a>,
    /// The token with a price of its own, `+0x80` and `+0x88`.
    pub native_token: Option<u64>,
    /// The first perp DEX.
    pub perps: &'a PerpMeta,
    pub perp_prices: &'a [PerpPrices],
    /// `+0x7a0`.
    pub usdt_usdc_px: f64,
    /// `+0x7a8`, in USDT.
    pub native_px: f64,
}

/// What is wrong with the prices of a token. The target collects these texts and drops them.
pub type Findings = BTreeMap<u64, Vec<&'static str>>;

/// Where the prices of a token come from besides its spot price.
enum Listing {
    Perp(u64),
    /// Only the spot price is expected.
    SpotOnly,
    Unknown,
}

/// The table at `0x799bf8`, by chain.
fn listing(chain: ChainSelector, token: u64) -> Listing {
    use ChainSelector::*;
    match (chain, token) {
        (Local, 3) | (Mainnet, 197) => Listing::Perp(0),
        (Testnet, 1) => Listing::Perp(125),
        (Testnet, 1105) => Listing::Perp(135),
        (Mainnet, 150) => Listing::Perp(159),
        (Testnet, 1204 | 1435 | 1503 | 1543 | 1544) | (Mainnet, 268 | 360) => Listing::SpotOnly,
        _ => Listing::Unknown,
    }
}

/// `0x452aec0`, for prices in order.
fn median(sorted: &[u64]) -> u64 {
    let middle = sorted.len() / 2;
    match sorted.len() {
        0 => 0,
        len if len % 2 == 0 => sorted[middle - 1].midpoint(sorted[middle]),
        _ => sorted[middle],
    }
}

/// `0x369aefa..0x369afcb`. The comparisons are between doubles.
fn bounded(px: u64, reserve: &Reserve) -> u64 {
    let change = |px: u64, bound: u64| px as f64 / bound as f64 - 1.0;
    let (low, high) = (reserve.min_oracle_px, reserve.max_oracle_px);
    let px = if low != 0 && change(px, low) < 0.0 {
        low
    } else {
        px
    };
    if high != 0 && change(px, high) > 0.0 {
        high
    } else {
        px
    }
}

impl PriceSources<'_> {
    /// `0x369f730`: a price in USDC as a raw spot price. `None` if it has none or rounds to zero.
    fn spot_px(&self, token: u64, px: f64) -> Result<Option<u64>, MetaError> {
        let Ok(px) = decimal_from_f64(px) else {
            return Ok(None);
        };
        let Some(digits) = self.spot.usdc_price_decimals(token)? else {
            return Ok(None);
        };
        let scaled = scale_decimal_to_u64(px, ScalerMode::RoundHalfEven, digits).ok();
        Ok(scaled.map(|px| px.value).filter(|px| *px != 0))
    }

    /// The mark price of the perp, then the oracle price. HYPE and PURR are quoted in USDC, all
    /// other perps in USDT.
    fn perp_samples(
        &self,
        token: u64,
        perp: u64,
        samples: &mut Vec<u64>,
        findings: &mut Vec<&'static str>,
    ) -> Result<(), MetaError> {
        let row = usize::try_from(perp)
            .ok()
            .filter(|_| self.perps.pdi == Pdi(0));
        let Some(row) = row.and_then(|at| self.perps.universe.get(at)) else {
            findings.push("missing perp");
            return Ok(());
        };
        let factor = match row.name.as_str() {
            "HYPE" | "PURR" => 1.0,
            _ => self.usdt_usdc_px,
        };
        let len = self.perp_prices.len();
        let prices = self.perp_prices.get(perp as usize);
        let prices = prices.ok_or(MetaError::PerpOutOfBounds { index: perp, len })?;
        let px = |raw| self.perps.px_to_f64(PerpAsset(perp), Px(raw));

        match self.spot_px(token, px(prices.mark)? * factor)? {
            Some(px) => samples.push(px),
            None => findings.push("mark px"),
        }
        let (oracle, missing) = if self.native_token == Some(token) {
            (self.native_px * self.usdt_usdc_px, "native oracle px")
        } else {
            (px(prices.oracle)? * factor, "oracle px")
        };
        match self.spot_px(token, oracle)? {
            Some(px) => samples.push(px),
            None => findings.push(missing),
        }
        Ok(())
    }

    /// The median of the prices found, or zero.
    fn token_px(&self, token: u64, findings: &mut Vec<&'static str>) -> Result<u64, MetaError> {
        let mut samples = Vec::new();
        match self.spot.prices.get(&token) {
            Some(px) => samples.push(*px),
            None => findings.push("spot px"),
        }
        let expected = match listing(self.chain, token) {
            Listing::Perp(perp) => {
                self.perp_samples(token, perp, &mut samples, findings)?;
                3
            }
            Listing::SpotOnly => 1,
            Listing::Unknown => {
                findings.push("missing perp");
                3
            }
        };
        if samples.len() != expected {
            findings.push("unexpected length");
        }
        samples.sort_unstable();
        if let (Some(low), Some(high)) = (samples.first(), samples.last()) {
            let ratio = *high as f64 / *low as f64;
            // Not a number if the only price is zero.
            if self.chain != ChainSelector::Testnet && !(ratio.is_finite() && ratio <= 1.01) {
                findings.push("unexpected range");
            }
        }
        let px = median(&samples);
        if px == 0 {
            findings.push("missing median");
        }
        Ok(px)
    }
}

/// `0x369a480`. Prices that are missing or far apart do not keep the median from being stored; only
/// a median of zero leaves the old price. Token 0 accrues interest but keeps its price.
pub fn refresh_reserves(
    reserves: &mut BTreeMap<u64, Reserve>,
    sources: &PriceSources<'_>,
    now: [u32; 3],
    fee_rate: u64,
) -> Result<Findings, MetaError> {
    let mut all = Findings::new();
    for (&token, reserve) in reserves {
        accrue(reserve, now, fee_rate);
        if token == 0 {
            continue;
        }
        let mut findings = Vec::new();
        let px = sources.token_px(token, &mut findings)?;
        if px != 0 {
            reserve.oracle_px = bounded(px, reserve);
        }
        if !findings.is_empty() {
            all.insert(token, findings);
        }
    }
    Ok(all)
}
