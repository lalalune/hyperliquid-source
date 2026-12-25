/// Asset number of the `index`th market of a perp dex.
#[inline]
pub fn encode(dex: usize, index: usize) -> usize {
    dex * 10_000 + index
}
