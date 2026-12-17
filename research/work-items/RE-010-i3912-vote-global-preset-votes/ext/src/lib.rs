#![forbid(unsafe_code)]
//! The part of the node state that `preset_votes` reads, and the two votes that it returns.

/// 240 bytes with a u64 tag. Only the two variants that are built here are described; `Other` gives the size.
/// The tags are the target's. The names are not known.
#[repr(u64)]
#[derive(Debug, PartialEq)]
pub enum Vote {
    Text(String, u64) = 88,
    Numbers(u64, u64, u64) = 119,
    Other([u64; 29]) = 120,
}

/// The chain byte follows CHAIN_AT bytes. The executors 0x28cd7a0 and 0x538cd30 have it at 0xb9a, 0x5397b50 at 0x170a:
/// they work on two different state types.
#[repr(C)]
pub struct State<const CHAIN_AT: usize> {
    pub before: [u8; CHAIN_AT],
    pub chain: u8,
}
pub type StateA = State<0xb9a>;
pub type StateB = State<0x170a>;
