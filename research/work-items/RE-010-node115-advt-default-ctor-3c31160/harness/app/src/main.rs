#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room reconstruction of node #115 FDE 0x3c31160..0x3c3122c (204 B):
//! Exchange serde default constructor for the 0xb8-byte digest signature tracker (`"at"`, `0.5`, `0.99`).

use std::hint::black_box;
use vt::{GenericVoteTracker, HybridMap, QuorumThresholds};

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest32(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Addr20(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValAddr(pub Addr20);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValKey(pub Digest32);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AbciHash(pub Digest32);
pub struct SigBytes(pub [u8; 65]);
#[derive(Clone, Copy)]
pub struct Timestamp(pub [u32; 3]);
#[derive(Clone, Copy, Default)]
pub struct Seconds(pub f64);

pub struct SettledQuorum<H> {
    pub hash: H,
    pub addr_sigs: HybridMap<Addr20, SigBytes>,
    pub val_sigs: HybridMap<ValAddr, SigBytes>,
}

pub struct ForkHashState<H> {
    pub active: bool,
    pub locked: Option<H>,
}

impl<H> Default for ForkHashState<H> {
    fn default() -> Self {
        Self {
            active: false,
            locked: None,
        }
    }
}

pub struct HeightStamp {
    pub time: Timestamp,
}

pub struct DigestSignatureTracker<H: Ord> {
    pub tracker: GenericVoteTracker<QuorumThresholds, u64, H, ValAddr, ValKey, SigBytes>,
    pub settled: Vec<(u64, SettledQuorum<H>)>,
    pub highest_settled_height: u64,
    pub height_times: HybridMap<u64, HeightStamp>,
    pub alert_duration: Seconds,
    pub fork_state: ForkHashState<H>,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<DigestSignatureTracker<AbciHash>>() == 0xb8);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, tracker) == 0x00);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, settled) == 0x48);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, height_times) == 0x60);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, highest_settled_height) == 0x80);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, alert_duration) == 0x88);
    assert!(offset_of!(DigestSignatureTracker<AbciHash>, fork_state) == 0x90);
};

#[inline(never)]
pub fn default_digest_signature_tracker() -> DigestSignatureTracker<AbciHash> {
    DigestSignatureTracker {
        tracker: GenericVoteTracker::new("at", QuorumThresholds { soft: 0.5, hard: 0.99 }),
        settled: Vec::new(),
        highest_settled_height: 0,
        height_times: HybridMap::default(),
        alert_duration: Seconds(0.0),
        fork_state: ForkHashState::default(),
    }
}

fn main() {
    let f: fn() -> DigestSignatureTracker<AbciHash> = default_digest_signature_tracker;
    black_box(f);
}
