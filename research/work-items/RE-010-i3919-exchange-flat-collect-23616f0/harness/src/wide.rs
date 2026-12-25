//! Items of 16 bytes collected over a flat map of a slice of 0x510-byte records.
use std::hint::black_box;
use std::num::NonZeroU64;
pub use crate::far::items;
#[repr(C)]
pub struct Record { pub head: [u64; 10], pub link: Option<NonZeroU64>, pub tail: [u8; 0x510 - 0x58] }
#[derive(Clone, Copy)]
pub enum Item { Linked(u64), Other(u64) }
/// One byte read through the captured reference; 0 and 1 give no item, 2 an item when the link is set, 3 and 4 always one.
#[derive(Clone, Copy, PartialEq)]
pub enum Mode { A, B, C, D, E }
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
/// Stand-in for the first-party collect in 0x2c37ee0 (call at 0x2c38111).
#[inline(never)]
pub fn produce(rs: &[Record], mode: &Mode) -> Vec<Item> { rs.iter().flat_map(move |r| items(r.link, mode)).collect() }
