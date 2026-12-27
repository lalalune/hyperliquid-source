//! Types of another crate: a dex, the oracle rows and a decimal. Names are guesses.
use std::hint::black_box;

/// A decimal: flags and a 96-bit number, as in `rust_decimal`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decimal {
    pub flags: u32,
    pub hi: u32,
    pub lo: u32,
    pub mid: u32,
}
/// Stand-in for the conversion of a float. The body is not node code: it keeps whole numbers up to a limit.
#[inline(never)]
pub fn decimal_from_f64(value: f64) -> Result<Decimal, String> {
    if black_box(value) < 1e9 {
        Ok(black_box(Decimal { flags: 0, hi: 0, lo: value as u32, mid: 0 }))
    } else {
        Err(black_box(String::new()))
    }
}

/// One perp of a dex.
pub struct Perp {
    pub words: [u64; 3],
    pub bytes: [u8; 5],
    pub size_decimals: u8,
    pub pad: [u8; 2],
}
#[repr(C)]
pub struct Dex {
    pub perps: Vec<Perp>,
    pub between: [u64; 7],
    /// +0x50
    pub id: u64,
}
const _: () = assert!(std::mem::offset_of!(Dex, id) == 0x50);

/// One oracle row, 96 bytes. The first word is the price.
pub struct Row(pub [u64; 12]);
pub struct Oracle {
    pub rows: Vec<Row>,
}

static POWERS_OF_TEN: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

impl Dex {
    /// Every asset of this dex, in row order.
    pub fn assets(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.perps.len() as u64).map(|local| self.id * 10_000 + local)
    }
    #[inline]
    fn price_decimals(&self, asset: u64) -> u8 {
        let local = (asset % 10_000) as usize;
        let perp = if asset / 10_000 == self.id && local < self.perps.len() { Some(&self.perps[local]) } else { None };
        6 - perp.unwrap().size_decimals
    }
}
impl Oracle {
    /// The price of an asset, or none if the conversion fails.
    #[inline]
    pub fn price(&self, dex: &Dex, asset: u64) -> Option<Decimal> {
        let local = (asset % 10_000) as usize;
        let price = self.rows[local].0[0] as f64;
        let scale = POWERS_OF_TEN[dex.price_decimals(asset) as usize];
        decimal_from_f64(price / scale).ok()
    }
}
