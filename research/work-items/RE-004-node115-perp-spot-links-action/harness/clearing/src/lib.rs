// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Perp dex rows, in a crate of their own: its functions use their own copy of the error's drop glue.
use err::L1Err;

#[repr(C)]
pub struct PerpDex { pub perps: [u64; 0x29], pub links: [u64; 4], pub z: [u8; 0x510 - 0x168] }
pub struct PerpDexes(pub Vec<PerpDex>);
impl PerpDexes {
    pub fn first(&mut self) -> Result<&mut PerpDex, L1Err> { self.0.get_mut(0).ok_or(L1Err::NoDex) }
    pub fn main_dex(&mut self) -> &mut PerpDex { self.first().unwrap() }
}
