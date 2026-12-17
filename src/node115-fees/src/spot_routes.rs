//! Resolved spot price paths feeding the tag-four account base.
use crate::vlm::SpotQuote;

/// The three maps at spot +0x58, +0xa0 and +0x130 are represented by
/// their occupied rows with unique keys. No hash-table layout is assumed.
pub struct SpotRoutes<'a> {
    pub first: &'a [[u8; 24]],
    pub second: &'a [[u8; 24]],
    pub records: &'a [[u8; 120]],
    pub metadata: &'a [[u8; 344]],
    pub pairs: &'a [[u8; 32]],
    /// Resolved +88 pointer and +96 count for each metadata row.
    pub lists: &'a [&'a [u64]],
}

fn word(row: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(row[at..at + 8].try_into().unwrap())
}

impl SpotRoutes<'_> {
    fn suppressed(&self, asset: u64) -> bool {
        let next =
            |rows: &[[u8; 24]], k| rows.iter().find(|r| word(*r, 8) == k).map(|r| word(r, 16));
        let Some(first) = next(self.first, asset) else {
            return false;
        };
        let Some(second) = next(self.second, first) else {
            return false;
        };
        self.records
            .iter()
            .find(|r| word(*r, 112) == second)
            .is_some_and(|r| word(r, 48) == first)
    }

    /// #115 0x3bf61d0. Supply the price reader at 0x3c11570 with
    /// its original context captured. Only one intermediate is tried.
    pub fn price(&self, asset: u64, mut read: impl FnMut(u64) -> u64) -> u64 {
        if asset == 0 || self.suppressed(asset) {
            return 0;
        }
        let list = |k: u64| {
            let _ = &self.metadata[k as usize];
            self.lists[k as usize]
        };
        let quote = |pair: u64| word(&self.pairs[pair as usize], 8);
        let direct = |indices: &[u64]| indices.iter().copied().find(|&p| quote(p) == 0);
        let indices = list(asset);
        if let Some(p) = direct(indices) {
            return read(p);
        }
        let Some(&first) = indices.first() else {
            return 0;
        };
        let intermediate = quote(first);
        let Some(other) = direct(list(intermediate)) else {
            return 0;
        };
        let left = read(other);
        let right = read(first);
        let row = &self.metadata[intermediate as usize];
        let digits = row[73].checked_sub(row[72]).expect("negative bridge scale");
        let scale = 10u64
            .checked_pow(digits.into())
            .expect("bridge scale overflow");
        compose(left, right, scale)
    }

    /// Use as the quote callback to VolumeMap::spot_base for nonzero keys.
    pub fn value(&self, asset: u64, amount: u64, read: impl FnMut(u64) -> u64) -> SpotQuote {
        SpotQuote::from_price(asset, amount, self.price(asset, read), self.metadata)
    }
}

// 0x3c201e0. Widening the initial product would lose the truncation
// when neither operand divides exactly on the overflow branch.
fn compose(a: u64, b: u64, scale: u64) -> u64 {
    if let Some(product) = a.checked_mul(b) {
        return product / scale;
    }
    let (divide, other) = if a.is_multiple_of(scale) {
        (a, b)
    } else if b.is_multiple_of(scale) {
        (b, a)
    } else {
        (a.max(b), a.min(b))
    };
    (divide / scale).checked_mul(other).unwrap_or(0)
}
