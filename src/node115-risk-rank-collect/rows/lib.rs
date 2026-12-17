//! Upstream crate for the node 115 rank collection (MIT, independently authored).
//! It instantiates Vec::push for (f64, [u8; 20]) rows, so rustc shares that growth path
//! with the downstream fold, which then calls it through the GOT as node 115 does.
#![forbid(unsafe_code)]

/// Appends one ranked row: the score and the 20-byte user.
pub fn push_ranked(list: &mut Vec<(f64, [u8; 20])>, row: (f64, [u8; 20])) {
    list.push(row)
}
