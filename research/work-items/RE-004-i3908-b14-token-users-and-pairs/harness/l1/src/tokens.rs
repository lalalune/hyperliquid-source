#![forbid(unsafe_code)]
//! First two tokens usable with a quote token.

use std::hint::black_box;

use hl_i3908_b14_one::next_token;

use crate::meta::SpotMeta;

/// Target `0x3c4af90` (521 B).
#[inline(never)]
pub fn first_two_3c4af90(meta: &SpotMeta, quote: usize) -> Option<(usize, usize)> {
    let mut quotes = meta.quotes.iter();
    let mut tokens = std::iter::from_fn(move || next_token(&mut quotes)).copied().filter(|&token| meta.pairs_only_with(token, quote));
    Some((tokens.next()?, tokens.next()?))
}

#[inline(never)]
pub fn anchor() {
    black_box(first_two_3c4af90 as fn(&SpotMeta, usize) -> Option<(usize, usize)>);
}
