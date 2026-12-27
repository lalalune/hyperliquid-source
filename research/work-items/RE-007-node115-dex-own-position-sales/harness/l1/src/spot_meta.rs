// SPDX-License-Identifier: MIT
/// Spot metadata, 128 bytes at `+0x90` of the exchange state.
#[repr(C)]
pub struct SpotMeta(pub [u64; 16]);
