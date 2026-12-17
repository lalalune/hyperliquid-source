//! Node #115 oracle and book prices of one perp asset as decimals.
//!
//! `View::prices` compiles to 0x22e4810 and 0x5361cb0.

use books::Books;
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

/// 60 bytes. The third option is always `None` here.
#[derive(Debug, PartialEq)]
pub struct Prices {
    pub oracle: Option<Decimal>,
    pub book: Option<Decimal>,
    pub other: Option<Decimal>,
}

pub struct View<'a> {
    pub oracle: &'a Oracle,
    pub asset: &'a u64,
    pub books: &'a Books,
    pub meta: &'a PerpMeta,
}

impl Oracle {
    /// Panics if the asset has no row.
    #[inline(always)]
    fn price(&self, asset: &u64) -> u64 {
        self.rows[(*asset % ASSETS_PER_DEX) as usize].price
    }
}

impl PerpMeta {
    /// Every asset of this dex, in row order.
    pub fn assets(&self) -> impl Iterator<Item = u64> + '_ {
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

    #[inline(always)]
    fn decimal(&self, asset: &u64, price: u64) -> Result<Decimal, Error> {
        decimal_from_f64(price as f64 / POW10[usize::from(self.price_decimals(*asset))])
    }
}

impl View<'_> {
    pub fn prices(self) -> Prices {
        let oracle = self.meta.decimal(self.asset, self.oracle.price(self.asset)).ok();
        let book = self.meta.decimal(self.asset, self.books.price(self.asset)).ok();
        Prices { oracle, book, other: None }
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
