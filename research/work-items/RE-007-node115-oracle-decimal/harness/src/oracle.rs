//! Node #115 oracle prices of one dex's perp assets as decimals.
//!
//! `Oracle::prices` compiles to the collectors 0x5b73430 and 0x5b99870 and
//! to its filter's call through a reference, 0x2774760 and 0x57d68c0.

use error::{decimal_from_f64, Error};
use rust_decimal::Decimal;

const ASSETS_PER_DEX: u64 = 10_000;

/// Powers of ten by `u8` exponent, as at 0x5ed748 and 0x91b7c0.
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[repr(C)]
pub struct OracleRow {
    pub price: u64,
    pub rest: [u64; 11],
}

#[repr(C)]
pub struct Oracle {
    pub rows: Vec<OracleRow>,
}

#[repr(C)]
pub struct PerpRow {
    pub words: [u64; 3],
    pub bytes: [u8; 5],
    pub size_decimals: u8,
    pub pad: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub rows: Vec<PerpRow>,
    pub words: [u64; 7],
    pub dex: u64,
}

impl PerpMeta {
    /// Every asset of this dex, in row order.
    fn assets(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.rows.len() as u64).map(|local| self.dex * ASSETS_PER_DEX + local)
    }

    /// Panics for another dex's asset, an unlisted one or more than six
    /// size decimals.
    fn price_decimals(&self, asset: u64) -> u8 {
        let local = (asset % ASSETS_PER_DEX) as usize;
        let row = if asset / ASSETS_PER_DEX == self.dex && local < self.rows.len() {
            Some(&self.rows[local])
        } else {
            None
        };
        6 - row.unwrap().size_decimals
    }
}

impl Oracle {
    /// Each listed asset with its price. Panics if one has no oracle row.
    #[inline(never)]
    pub fn prices(&self, meta: &PerpMeta) -> Vec<(u64, Decimal)> {
        meta.assets()
            .filter_map(|asset| {
                let local = (asset % ASSETS_PER_DEX) as usize;
                let price = self.rows[local].price as f64;
                let scale = POW10[usize::from(meta.price_decimals(asset))];
                let price = decimal_from_f64(price / scale).ok()?;
                Some((asset, price))
            })
            .collect()
    }
}

/// Other places that drop an `Error`, so this crate's glue stays out of line.
#[inline(never)]
pub fn discard(result: Result<u64, Error>) -> Option<u64> {
    result.ok()
}

#[inline(never)]
pub fn discard_both(a: Error, b: Error) {
    drop(a);
    drop(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prices(dex: u64, oracle: &[u64], size_decimals: &[u8]) -> Vec<(u64, Decimal)> {
        let rows = oracle.iter().map(|&price| OracleRow {
            price,
            rest: [0; 11],
        });
        let perps = size_decimals.iter().map(|&size_decimals| PerpRow {
            words: [0; 3],
            bytes: [0; 5],
            size_decimals,
            pad: [0; 2],
        });
        let meta = PerpMeta {
            rows: perps.collect(),
            words: [0; 7],
            dex,
        };
        let oracle = Oracle {
            rows: rows.collect(),
        };
        oracle.prices(&meta)
    }

    #[test]
    fn scales_by_six_minus_size_decimals() {
        let decimal = |text: &str| text.parse::<Decimal>().unwrap();
        assert_eq!(
            prices(3, &[123_456, 123_456, 0, 5], &[2, 6, 0, 5]),
            [
                (30_000, decimal("12.3456")),
                (30_001, decimal("123456")),
                (30_002, Decimal::ZERO),
                (30_003, decimal("0.5")),
            ]
        );
        assert_eq!(prices(0, &[7], &[]), []);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn rejects_a_missing_oracle_row() {
        prices(0, &[1], &[0, 0]);
    }

    #[test]
    #[should_panic(expected = "attempt to subtract with overflow")]
    fn rejects_seven_size_decimals() {
        prices(0, &[1], &[7]);
    }

    #[test]
    #[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
    fn rejects_another_dex() {
        let meta = PerpMeta {
            rows: Vec::new(),
            words: [0; 7],
            dex: 1,
        };
        meta.price_decimals(0);
    }
}
