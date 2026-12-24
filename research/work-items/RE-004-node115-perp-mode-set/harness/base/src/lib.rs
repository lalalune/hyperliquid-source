//! Stand-ins for node #115 base types used by the 0x4472ba0 reconstruction.
pub mod l1_map;

use l1_map::L1Map;

#[repr(C)]
pub struct Info {
    pub name: String,
    pub max_leverage: u32,
    pub sz_decimals: u8,
    pub mode: u8,
    pub pad: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<Info>,
    pub words: [u64; 7],
    pub dex: u64,
}

/// Inner value of the 0x44789d0 map. The node's inner map holds 88-byte keys
/// (its slice drop 0x452e430 frees 0x58-byte rows); Vec<u64> is a stand-in
/// whose drop shape keeps VecDeque::drop inlined here as in the node (the
/// node-faithful L1Map<[u64; 11], ()> keeps VecDeque::drop out of line in
/// this harness). Only the out-of-line slice drop calls are compared.
pub type Users = L1Map<u64, Vec<u64>>;

/// Boundary for the GOT slot 0x64eaab0 (0x44789d0, body not modelled).
#[inline(never)]
pub fn asset_sets_44789d0(meta: &PerpMeta) -> L1Map<u64, Users> {
    std::hint::black_box(meta);
    std::hint::black_box(L1Map::Small(std::collections::VecDeque::new()))
}
