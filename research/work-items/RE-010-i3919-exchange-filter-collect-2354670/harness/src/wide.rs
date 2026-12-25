//! Items of 16 bytes collected from the records of a slice whose optional word at +0x50 is set.
use std::hint::black_box;
use std::num::NonZeroU64;
#[repr(C)]
pub struct Record { pub head: [u64; 10], pub link: Option<NonZeroU64>, pub tail: [u8; 0x510 - 0x58] }
#[derive(Clone, Copy)]
pub enum Item { Linked(u64), Other(u64) }
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
/// Stand-in for the first-party collect in 0x2c37ee0 (call at 0x2c37f8e).
#[inline(never)]
pub fn produce(rs: &[Record]) -> Vec<Item> {
    rs.iter().filter_map(|r| r.link.map(|l| Item::Linked(l.get()))).collect()
}
