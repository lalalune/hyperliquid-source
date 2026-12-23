#![forbid(unsafe_code)]
//! Upstream book crate: the two-sided best-price reader of RE-006-node115-orderbook-best-prices
//! (`Book<L>::best_iter`, the 650-byte "stepping in place" form at 0x46df820), kept generic and
//! WITHOUT `#[inline(never)]`. rustc exports `#[inline(never)]` generics from the defining crate
//! with default visibility, which turns the downstream call into a GOT call; a plain generic is
//! instantiated downstream with hidden visibility and is called directly, as in node 115.
pub mod smallmap;
use smallmap::SmallMap;
use std::num::NonZeroU64;

/// Levels of one side, keyed by a signed price whose absolute value is the price.
pub struct Side<L> {
    levels: SmallMap<i64, L>,
}
pub struct Book<L> {
    sides: [Side<L>; 2],
}
pub type Prices = [Option<NonZeroU64>; 2];

fn px(key: &i64) -> Option<NonZeroU64> {
    NonZeroU64::new(key.unsigned_abs())
}

impl<L> Side<L> {
    fn best_iter(&self) -> Option<NonZeroU64> {
        self.levels.iter().next().and_then(|(k, _)| px(k))
    }
}

impl<L> Book<L> {
    /// Best price of each side (0 or a zero key reads as absent).
    pub fn best(&self) -> Prices {
        [self.sides[0].best_iter(), self.sides[1].best_iter()]
    }
}
