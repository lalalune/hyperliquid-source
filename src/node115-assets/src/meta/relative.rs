//! Price adjustment and tick selection for the #115 relative price callers.
use super::{FixedTickIndex, MetaError, PerpAsset, PerpMeta, Px, SpotAsset, SpotMeta, Token};

fn capped_scale(price: Px, decimals: u8) -> u64 {
    // The significant-digit scale never exceeds 10^15. A larger decimal
    // power, including one that overflows u64, cannot lower the result.
    let scale = crate::five_significant_digits::scale(price.raw());
    scale.min(10_u64.saturating_pow(decimals.into()))
}

fn adjust(
    price: Px,
    diff: f64,
    advance: bool,
    divisor: impl FnOnce(Px) -> Result<u64, MetaError>,
) -> Result<Px, MetaError> {
    let factor = if advance { 1.0 - diff } else { 1.0 + diff };
    let shifted = (price.raw() as f64 * factor).round();
    // The target discards infinities before the saturating float cast.
    let raw = if shifted.is_finite() {
        (shifted as u64).max(1)
    } else {
        1
    };
    let step = divisor(Px(raw))?;
    let ticks = (raw / step).saturating_add(u64::from(advance));
    Ok(Px(ticks.saturating_mul(step).max(1)))
}

impl PerpMeta {
    /// #115 0x2891f50 and 0x5a01110 cap the five-digit scale by the
    /// whole-price unit after checking the PDI, local index and precision.
    pub fn price_divisor(&self, asset: PerpAsset, price: Px) -> Result<u64, MetaError> {
        Ok(capped_scale(price, self.px_decimals(asset)?))
    }

    /// #115 0x2891e00 and 0x5a00e70. With advance set, subtract the
    /// relative difference and take the strictly next tick. Otherwise add
    /// the difference and round down to the tick. The result is at least 1.
    pub fn relative_price(
        &self,
        asset: PerpAsset,
        price: Px,
        diff: f64,
        advance: bool,
    ) -> Result<Px, MetaError> {
        adjust(price, diff, advance, |raw| self.price_divisor(asset, raw))
    }
}

impl SpotMeta {
    /// #115 0x2892150 and 0x5a01310. The caller supplies membership in
    /// the base-token table probed at 0x3d1a200. A hit skips decimal lookup.
    pub fn price_divisor(
        &self,
        pair: SpotAsset,
        price: Px,
        has_fixed_tick: impl FnOnce(Token) -> bool,
    ) -> Result<u64, MetaError> {
        self.checked_divisor(pair, price, |base| Ok(has_fixed_tick(base)))
    }

    fn checked_divisor(
        &self,
        pair: SpotAsset,
        price: Px,
        lookup: impl FnOnce(Token) -> Result<bool, MetaError>,
    ) -> Result<u64, MetaError> {
        if lookup(self.pair_entry(pair)?.base)? {
            return Ok(1000);
        }
        Ok(capped_scale(price, self.pair_price_decimals(pair)?))
    }

    /// #115 0x2891cb0 and 0x5a00fc0. Uses the same direction flag as
    /// [PerpMeta::relative_price] and selects the tick on the shifted price.
    pub fn relative_price(
        &self,
        pair: SpotAsset,
        price: Px,
        diff: f64,
        advance: bool,
        has_fixed_tick: impl FnOnce(Token) -> bool,
    ) -> Result<Px, MetaError> {
        adjust(price, diff, advance, |raw| {
            self.price_divisor(pair, raw, has_fixed_tick)
        })
    }

    /// Follow the #115 fixed-tick lookup before reading token decimals.
    /// An invalid candidate index fails the lookup even on a key mismatch.
    pub fn indexed_price_divisor(
        &self,
        pair: SpotAsset,
        price: Px,
        index: &FixedTickIndex<'_>,
    ) -> Result<u64, MetaError> {
        self.checked_divisor(pair, price, |base| index.contains(base))
    }

    /// #115 0x2891cb0 and 0x5a00fc0 with the index at metadata +0x48.
    pub fn indexed_relative_price(
        &self,
        pair: SpotAsset,
        price: Px,
        diff: f64,
        advance: bool,
        index: &FixedTickIndex<'_>,
    ) -> Result<Px, MetaError> {
        adjust(price, diff, advance, |raw| {
            self.indexed_price_divisor(pair, raw, index)
        })
    }
}
