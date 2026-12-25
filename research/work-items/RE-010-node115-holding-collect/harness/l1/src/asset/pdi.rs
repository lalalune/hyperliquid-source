//! Perp dex index asset encoding (node 115 file l1/src/asset/pdi.rs).
//!
//! Node 115 reports the overflow of pdi * 10_000 + index at
//! l1/src/asset/pdi.rs:32:14; the expression below starts there.
//! The other lines of that file are not recovered.
























#[inline]
pub fn encode(pdi: usize, index: usize) -> usize {
    let id = pdi * 10_000 + index;
    id
}
