//! What the published execution state holds.
use bl::{Address, L1Map};
use node::{Epoch, Projection, Signers};
use std::collections::BTreeSet;
mod channel;
pub mod locks;
pub mod publisher;
pub mod bulk;
mod view;

/// Stand-in: only the fields used here are named; the words between them are not known.
#[repr(C)]
pub struct State {
    gap_0: [u64; 2],
    pub height: u64,
    gap_18: [u64; 3],
    pub round: u64,
    gap_38: [u8; 0x170a - 0x38],
    pub chain: bl::Chain,
    gap_170b: [u8; 0x18f8 - 0x170b],
    pub signers: Signers,
    gap_s: [u8; 0x1940 - 0x18f8 - size_of::<Signers>()],
    pub epochs: L1Map<u64, Epoch>,
    gap_1960: [u64; 9],
    pub peers: L1Map<Address, Rows>,
    gap_19c8: [u64; 16],
    pub removed: L1Map<u64, BTreeSet<Address>>,
    gap_1a68: [u64; 2],
    pub current: BTreeSet<Address>,
    gap_1a90: [u64; (0x1be8 - 0x1a90) / 8],
    pub excluded: BTreeSet<Address>,
    gap_1c00: [u64; (0x4450 - 0x1c00) / 8],
    pub placed: Placed,
    gap_4470: [u64; (0x4998 - 0x4470) / 8],
    pub enabled: bool,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, round) == 0x30 && at!(State, chain) == 0x170a && at!(State, signers) == 0x18f8 && at!(State, epochs) == 0x1940);
    assert!(at!(State, peers) == 0x19a8 && at!(State, removed) == 0x1a48 && at!(State, current) == 0x1a78);
    assert!(at!(State, height) == 0x10 && at!(State, excluded) == 0x1be8 && at!(State, placed) == 0x4450 && at!(State, enabled) == 0x4998);
};
pub use seats::{Placed, Places};
pub use publisher::Validators;

/// Result of 0x24b7700: two trees, a word and a byte.
pub struct View { pub excluded: BTreeSet<Address>, pub active: BTreeSet<Address>, pub height: u64, pub enabled: bool }

/// The fields are stored in this order; their offsets follow from their niches.
pub struct Snapshot {
    pub round: u64,
    pub removed: Vec<(u64, BTreeSet<Address>)>,
    pub epochs: Vec<(u64, Projection)>,
    pub current: BTreeSet<Address>,
    pub peers: Option<L1Map<Address, Entry>>,
    pub view: View,
}

/// Per-address record of 40 bytes. #115 has a map there; 0x53d78c0 looks the peer up in its first element.
pub struct Rows(pub [u64; 5]);
/// 12 bytes, aligned to 4; zero in the first word is the niche.
#[derive(Clone, Copy)]
pub struct Entry(pub std::num::NonZeroU32, pub [u32; 2]);
/// Stand-in for the lookup in 0x53d78c0.
#[inline(never)]
pub(crate) fn near<'a>(v: &'a Rows, peer: &Address) -> Option<&'a Entry> {
    if v.0[4] == u64::from(peer.0[0]) { Some(unsafe { &*v.0.as_ptr().cast() }) } else { None }
}

/// Scaffolding: a second caller of the shared callees, which #115 has too.
pub fn other(v: &Validators, set: &BTreeSet<Address>) -> (View, BTreeSet<Address>) { (view::view(v), set.iter().copied().collect()) }

/// Scaffolding: further users of the tree iterators, which #115 has too.
pub fn newest(s: &State) -> (Option<u64>, Option<u64>) {
    let (mut a, mut b) = (None, None);
    let (mut r, mut e) = (s.removed.iter(), s.epochs.iter());
    while let Some((k, v)) = r.next_back() { if v.is_empty() { a = Some(*k); } }
    while let Some((k, v)) = e.next_back() { if v.active.is_empty() { b = Some(*k); } }
    (a, b)
}

/// Scaffolding: a second user of the consuming set iterator, which #115 has too.
pub fn total(set: BTreeSet<Address>) -> u64 { set.into_iter().map(|a| u64::from(a.0[0])).sum() }

/// Scaffolding: a second place that drops a projection, which #115 has too.
pub fn signers(rows: Projection) -> usize { rows.signers.len() }

