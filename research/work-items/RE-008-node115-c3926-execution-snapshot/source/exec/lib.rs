//! What the published execution state holds.
use bl::{Address, L1Map};
use node::{Epoch, Projection, Signers};
use std::collections::BTreeSet;
pub mod bulk;
mod view;
use view::view;


/// Stand-in: only the fields used here are named; the words between them are not known.
#[repr(C)]
pub struct State {
    gap_0: [u64; 2],
    pub height: u64,
    gap_18: [u64; 3],
    pub round: u64,
    gap_38: [u64; 364],
    gap_b98: [u8; 2],
    pub chain: u8,
    gap_b9b: [u8; 5],
    gap_ba0: [u64; 61],
    pub signers: Signers,
    gap_s: [u8; 0xdd0 - 0xd88 - size_of::<Signers>()],
    pub epochs: L1Map<u64, Epoch>,
    gap_df0: [u64; 9],
    pub peers: L1Map<Address, [u32; 11]>,
    gap_e58: [u64; 16],
    pub removed: L1Map<u64, BTreeSet<Address>>,
    gap_ef8: [u64; 2],
    pub current: BTreeSet<Address>,
    gap_f20: [u64; 0x1078 / 8 - 0xf20 / 8],
    pub excluded: BTreeSet<Address>,
    gap_1090: [u64; 0x3e28 / 8 - 0x1090 / 8],
    pub enabled: bool,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, round) == 0x30 && at!(State, chain) == 0xb9a && at!(State, signers) == 0xd88 && at!(State, epochs) == 0xdd0);
    assert!(at!(State, peers) == 0xe38 && at!(State, removed) == 0xed8 && at!(State, current) == 0xf08);
    assert!(at!(State, height) == 0x10 && at!(State, excluded) == 0x1078 && at!(State, enabled) == 0x3e28);
};

pub struct Validators<'a>(pub &'a State);

/// Result of 0x24b7700: two trees, a word and a byte.
pub struct View { pub excluded: BTreeSet<Address>, pub active: BTreeSet<Address>, pub height: u64, pub enabled: bool }

/// The fields are stored in this order; their offsets follow from their niches.
pub struct Snapshot {
    pub round: u64,
    pub removed: Vec<(u64, BTreeSet<Address>)>,
    pub epochs: Vec<(u64, Projection)>,
    pub current: BTreeSet<Address>,
    pub peers: Option<L1Map<Address, u64>>,
    pub view: View,
}

impl Validators<'_> {
    /// 0x2af6580. History newer than `since` (rounds of the removed sets, rounds of the epochs), newest first.
    pub fn snapshot(&self, since: &Option<(u64, u64)>, peer: &Option<Address>) -> Snapshot {
        let state = self.0;
        let signers = &state.signers;
        let mut removed = Vec::new();
        for (&round, set) in state.removed.iter().rev() {
            if let Some((first, _)) = since && round <= *first { break; }
            removed.push((round, set.iter().copied().collect()));
        }
        let mut epochs = Vec::new();
        for (round, epoch) in state.epochs.iter().rev() {
            if let Some((_, first)) = since && round <= first { break; }
            if epoch.stakes.rows.is_empty() { continue; }
            epochs.push((*round, node::project(state.chain, epoch, signers)));
        }
        let current = state.current.iter().copied().collect();
        let peers = peer.map(|peer| {
            state.peers.iter().map(|(k, v)| (*k, near(v, &peer))).collect::<L1Map<_, _>>().into_iter().map(|(k, v)| (k, v)).collect()
        });
        Snapshot { round: state.round, removed, epochs, current, peers, view: view(self) }
    }
}

/// Stand-in for the value that 0x2cfb470 computes from a row and the peer.
fn near(v: &[u32; 11], peer: &Address) -> u64 { v.iter().zip(peer.0).map(|(a, b)| *a as u64 * b as u64).sum() }

type Built = (View, BTreeSet<Address>, L1Map<Address, u64>, L1Map<Address, u64>);

/// Scaffolding: a second caller of the shared callees, which #115 has too.
pub fn other(v: &Validators, set: &BTreeSet<Address>, map: L1Map<Address, u64>, peer: Address) -> Built {
    (view(v), set.iter().copied().collect(), map.into_iter().collect(), v.0.peers.iter().map(|(k, v)| (*k, near(v, &peer))).collect())
}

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

bulk::steps! { step0 step1 }
