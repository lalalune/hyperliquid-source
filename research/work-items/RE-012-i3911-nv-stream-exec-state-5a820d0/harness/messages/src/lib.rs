#![forbid(unsafe_code)]
//! Clean-room 176-byte `PeerView` execution update payload matching node #115 `0x5a820d0`.
use base::l1_map::L1Map;
use std::collections::BTreeSet;

pub type Address = [u8; 20];
pub type Digest = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PeerId(pub [u8; 20]);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stakes {
    pub weights: L1Map<Address, u64>,
    pub jailed: BTreeSet<Address>,
}

/// 176-byte execution update (`0xb0` bytes; `Vec`'s `Cap` provides the `Option`/`TryPopResult` niche
/// at `+0x00`, with tail payload `0xa8` bytes copied at `0x5a822e0..0x5a823b2`).
#[repr(C)]
pub struct PeerView {
    pub rounds: Vec<(u64, BTreeSet<Address>)>,
    pub stakes: Vec<(u64, Stakes)>,
    pub jailed: BTreeSet<Address>,
    pub current: Option<L1Map<Digest, ()>>,
    pub known: BTreeSet<PeerId>,
    pub pad: [u64; 2],
    pub execution: u64,
    pub active: BTreeSet<Address>,
}
