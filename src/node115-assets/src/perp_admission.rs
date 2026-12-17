//! Price admission at #115 0x28946b0 after account and asset resolution.
//! Callers provide the resolved oracle and the state fields read at 0x2c6f290.
use crate::{
    PerpAsset, PerpMeta, Px,
    perp_grid::GridQuantities,
    perp_notional::{MarginTables, NotionalError, PriceRoute},
    spot_price_band,
};

/// Signed first word and unsigned trailing words in each comparison key.
/// Names describe comparisons only. Units of the counters remain unknown.
#[derive(Clone, Copy, Debug)]
pub struct Activation {
    pub current: (i32, u32, u32),
    pub required: (i32, u32, u32),
    pub counter: u64,
    pub minimum: u64,
    pub base: u64,
}

impl Activation {
    pub fn status(self) -> u8 {
        if self.current >= self.required && self.counter >= self.minimum {
            2
        } else {
            u8::from(self.counter >= self.base.saturating_add(5000))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AdmissionError {
    Price(NotionalError),
    /// 0x78 with the returned low byte at +2.
    Inactive(u8),
    /// 0x63 with the percentage at +8.
    OutsideBand(f64),
}

#[derive(Clone, Copy, Debug)]
pub struct PriceChecks {
    pub oracle: Px,
    pub route: PriceRoute,
    pub activation: Activation,
    pub distance: f64,
}

impl PerpMeta {
    /// Evaluate the price portion only. Zero lots require separate caller
    /// authorization and still pass through the activation and band checks.
    pub fn admit_order_prices(
        &self,
        asset: PerpAsset,
        order: GridQuantities,
        checks: PriceChecks,
        tables: &MarginTables<'_>,
    ) -> Result<(), AdmissionError> {
        let PriceChecks {
            oracle,
            route,
            activation,
            distance,
        } = checks;
        self.check_order_prices(asset, order, oracle, route, tables)
            .map_err(AdmissionError::Price)?;
        let status = activation.status();
        // Raw wire bytes +9 and +0 must be 2 and 0 to bypass inactivity.
        if status != 2 && (order.trigger.is_some() || route.plain_selector != 0) {
            return Err(AdmissionError::Inactive(status));
        }
        // 0x2894cbe restores the original trigger after the market shift.
        let reference = order.trigger.unwrap_or(oracle);
        let decision =
            spot_price_band::perp(&route.owner, order.limit.raw(), reference.raw(), distance);
        match decision.band_percent {
            Some(percent) => Err(AdmissionError::OutsideBand(percent)),
            None => Ok(()),
        }
    }
}

mod wire;
pub use wire::{WirePriceError, WirePriceState};

mod registry;
pub use registry::{DexPrices, RowPriceError, admit_row_prices};

mod activation;
pub use activation::{CompactActivation, ExtendedActivation};
