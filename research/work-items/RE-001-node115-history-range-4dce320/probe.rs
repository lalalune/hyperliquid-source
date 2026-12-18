mod mymap;
use mymap::{L1Map, Range};
use std::ops::{RangeInclusive, RangeToInclusive};
#[unsafe(no_mangle)]
pub fn gossip(m: &L1Map<u64, [u64; 2]>, r: RangeInclusive<u64>) -> Range<'_, u64, [u64; 2]> {
    m.range(r)
}
#[unsafe(no_mangle)]
pub fn stake(m: &L1Map<u64, [u64; 7]>, r: RangeToInclusive<u64>) -> Range<'_, u64, [u64; 7]> {
    m.range(r)
}
#[unsafe(no_mangle)]
pub fn jailed(m: &L1Map<u64, [u64; 3]>, r: RangeToInclusive<u64>) -> Range<'_, u64, [u64; 3]> {
    m.range(r)
}
