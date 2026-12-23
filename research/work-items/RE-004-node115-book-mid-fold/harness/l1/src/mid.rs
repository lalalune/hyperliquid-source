//! RE-004 clean-room model of node 115 FDE 0x37bf540: the `Map::fold` that `Vec::extend` /
//! `collect` runs over a slice of 288-byte records, pushing `(key, mid price)` pairs.
use hl_bm_book::{Book, Prices};
use std::hint::black_box;

/// Opaque 128-byte level (RE-006 `LevelA`); only the book's iterator touches it.
pub struct Level(pub [u64; 16]);

/// 288-byte record (stride 0x120 in the target): the book at +0xa8 and the key at +0x110 are
/// the only fields the fold reads. The padding words are not recovered.
#[repr(C)]
pub struct Rec {
    pub pad0: [u64; 21],
    pub book: Book<Level>,
    pub pad1: [u64; 5],
    pub key: u64,
    pub pad2: u64,
}

/// Mid price: 0 unless both sides are present, else the overflow-free floor average
/// `(a & b) + ((a ^ b) >> 1)` that `u64::midpoint` compiles to.
fn mid(p: Prices) -> u64 {
    let [a, b] = p.map(|x| x.map_or(0, std::num::NonZeroU64::get));
    if a == 0 || b == 0 { 0 } else { a.midpoint(b) }
}

/// One shared closure type, so every user below reaches the same `Map::fold` instance.
fn mid_iter(recs: &[Rec]) -> impl Iterator<Item = (u64, u64)> + '_ {
    recs.iter().map(|r| (r.key, mid(r.book.best())))
}

#[inline(never)]
pub fn mids(recs: &[Rec]) -> Vec<(u64, u64)> {
    mid_iter(recs).collect()
}

#[inline(never)]
pub fn mids_into(v: &mut Vec<(u64, u64)>, recs: &[Rec]) {
    v.extend(mid_iter(recs));
}

pub fn anchor_mid() {
    black_box(mids as fn(&[Rec]) -> Vec<(u64, u64)>);
    black_box(mids_into as fn(&mut Vec<(u64, u64)>, &[Rec]));
}
