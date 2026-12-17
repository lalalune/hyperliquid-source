//! One of two callers; its `collect` is 0x5b93f40 or 0x5b9a9e0 (same body).

use crate::prices::{Oracle, PerpMeta, Prices, View};
use books::Books;

#[inline(never)]
pub fn collect(oracle: &Oracle, books: &Books, meta: &PerpMeta) -> Vec<Prices> {
    let prices = move |asset| View { oracle, asset: &asset, books, meta }.prices();
    meta.assets().map(prices).collect()
}
