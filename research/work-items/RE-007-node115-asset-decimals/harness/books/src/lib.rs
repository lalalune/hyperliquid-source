//! The perp books of one dex, as far as the price lookup needs them.

const ASSETS_PER_DEX: u64 = 10_000;

/// 288 bytes; only the size, +0x108 and the external call are target facts.
#[repr(C)]
pub struct Book {
    pub best: [u64; 2],
    pub words: [u64; 31],
    pub last: u64,
    pub rest: [u64; 2],
}

pub struct Books {
    pub rows: Vec<Book>,
}

#[inline(never)]
fn median(prices: &mut [u64]) -> u64 {
    prices.sort_unstable();
    prices[prices.len() / 2]
}

impl Book {
    /// Stand-in for 0x38d26a0, the median of the nonzero best prices and the
    /// last one. Not a match of that function.
    #[inline(never)]
    pub fn price(&self) -> u64 {
        let mut prices: Vec<u64> = self.best.iter().copied().filter(|&px| px != 0).collect();
        prices.push(self.last);
        match median(&mut prices) {
            0 => self.last,
            px => px,
        }
    }
}

impl Books {
    /// Panics if the asset has no book.
    pub fn price(&self, asset: &u64) -> u64 {
        self.rows[(*asset % ASSETS_PER_DEX) as usize].price()
    }
}
