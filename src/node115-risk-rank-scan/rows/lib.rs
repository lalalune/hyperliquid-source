//! Upstream crate for the node 115 rank scan (MIT, independently authored).
//! It instantiates Vec::push for ([u8; 20], (f64, [u8; 20])) rows, so rustc shares that growth
//! path with the downstream fold, which then calls it through the GOT as node 115 does (0x64e8cb0).
#![forbid(unsafe_code)]

/// Appends one scored row: the user, then the score and the ranked user.
pub fn push_scored(list: &mut Vec<([u8; 20], (f64, [u8; 20]))>, row: ([u8; 20], (f64, [u8; 20]))) {
    list.push(row)
}
