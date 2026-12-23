//! 0x421a740: membership of a 20-byte address in three numbered ranges.
use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// Addresses with one leading tag byte and a big-endian number below `count` in the last eight bytes.
pub fn numbered(tag: u8, count: u64) -> Range<Address> {
    let mut start = [0u8; 20];
    let mut end = [0u8; 20];
    start[0] = tag;
    start[12..].copy_from_slice(&0u64.to_be_bytes());
    end[0] = tag;
    end[12..].copy_from_slice(&count.to_be_bytes());
    Range { end: Address(end), start: Address(start) }
}
#[inline]
fn within(address: &Address, tag: u8, count: u64) -> bool {
    numbered(tag, count).contains(address)
}
#[inline(never)]
pub fn is_reserved(address: &Address) -> bool {
    within(address, 0x30, 1_000_000) || within(address, 0x31, 1_000_000) || within(address, 0x32, 99_999)
}
