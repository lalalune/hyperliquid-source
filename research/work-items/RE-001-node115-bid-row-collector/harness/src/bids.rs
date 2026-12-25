//! Bids of 24 bytes to rows of 648 bytes through a filter.
use std::hint::black_box;
/// Input row of the bids, 24 bytes.
#[derive(Clone, Copy)]
pub struct Bid(pub u64, pub u64, pub f64);
/// Owned list of 32-byte items.
pub type Names = Option<Vec<[u8; 32]>>;
pub const NONE: Names = None;
/// Row of 648 bytes with owned parts; its first word is a two-valued tag.
pub struct Both { pub head: Option<[u64; 5]>, pub names: [Names; 4], pub rest: [u64; 63] }
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
fn row(x: u64, scale: f64) -> Both { Both { head: if x & 2 == 0 { None } else { Some([x; 5]) }, names: [NONE; 4], rest: [scale.to_bits() ^ x; 63] } }
/// The closure bodies are stand-ins: long enough to stay calls.
#[inline(never)]
pub fn first(v: Vec<Bid>, scale: &f64, sum: &mut u64, seen: &mut Vec<u64>) -> Vec<Both> {
    v.into_iter().filter_map(|Bid(a, b, c)| {
        let mut x = a ^ b; filler!(x); *sum += x; seen.push(x);
        if x & 4 == 0 { return None; }
        Some(row(x, *scale * c))
    }).collect()
}
#[inline(never)]
pub fn second(v: Vec<Bid>, scale: &f64, sum: &mut u64, seen: &mut Vec<u64>) -> Vec<Both> {
    v.into_iter().filter_map(|Bid(a, b, c)| {
        let mut x = a ^ b; filler!(x); *sum += x + 1; seen.push(x);
        if x & 8 == 0 { return None; }
        Some(row(x, *scale * c))
    }).collect()
}
