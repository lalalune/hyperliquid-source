//! Write path of the per-user token ledger at user value `+0xa0` of node #115.
//!
//! `0x3c1a3f0` (only caller `0x44896f0`) and `0x3c1a250` (only caller `0x3c1ae50`) take the
//! ledger cell of one `u64` key through the hybrid-map entry `0x3cd7aa0` and the value accessor
//! `0x3f14bc0`. The entry applies the same representation policy as the daily lane windows
//! ([`crate::daily_credit`]): a tree under 32 rows becomes a deque first (`0x3cd7acf`
//! `cmp $0x20`), and a deque without the key that holds 64 rows becomes a tree
//! (`0x3cd7c0b` `cmpq $0x3f`). A missing cell is created zeroed (`0x3f14bed`). No entry
//! call removes a row and no key is compared with a date.
//!
//! `0x3c1a3f0` adds to word 0 of the cell, the word that the referral selector `0x3c17390`
//! ([`crate::referral_volume`]) sums over every row. `0x3c1a250` returns at once for an amount
//! of 0; otherwise it takes the same entry and adds to word 1, which the selector ignores.
//! `RE-004-i3913-referral-ledger-writers` interprets both on deque and B-tree ledgers.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};

use crate::daily_credit::{RING_TO_TREE_AT, TREE_TO_RING_BELOW};
use crate::referral_volume::{TokenVolume, TokenVolumes};

/// The cell of `key`, created zeroed when absent (`0x3cd7aa0` + `0x3f14bc0`).
pub fn token_entry(volumes: &mut TokenVolumes, key: u64) -> &mut TokenVolume {
    token_entry_with_limits(volumes, key, TREE_TO_RING_BELOW, RING_TO_TREE_AT)
}

/// [`token_entry`] with the two representation limits as parameters.
pub fn token_entry_with_limits(
    volumes: &mut TokenVolumes,
    key: u64,
    tree_to_ring_below: usize,
    ring_to_tree_at: usize,
) -> &mut TokenVolume {
    if let TokenVolumes::Tree(tree) = volumes
        && tree.len() < tree_to_ring_below
    {
        let ring: VecDeque<_> = std::mem::take(tree).into_iter().collect();
        *volumes = TokenVolumes::Deque(ring);
    }
    let mut promote: Option<BTreeMap<u64, TokenVolume>> = None;
    let slot = match &mut *volumes {
        TokenVolumes::Deque(ring) => match ring.binary_search_by(|row| row.0.cmp(&key)) {
            Ok(at) => Some(at),
            Err(at) if ring.len() < ring_to_tree_at => {
                ring.insert(at, (key, TokenVolume::default()));
                Some(at)
            }
            Err(_) => {
                promote = Some(std::mem::take(ring).into_iter().collect());
                None
            }
        },
        TokenVolumes::Tree(_) => None,
    };
    if let Some(tree) = promote {
        *volumes = TokenVolumes::Tree(tree);
    }
    match (volumes, slot) {
        (TokenVolumes::Deque(ring), Some(at)) => &mut ring[at].1,
        (TokenVolumes::Tree(tree), None) => tree.entry(key).or_default(),
        _ => unreachable!("a deque always yields an index and a tree never does"),
    }
}

/// `0x3c1a3f0`'s ledger step: the cell is taken even for an amount of 0, then word 0 gains
/// `amount`, saturating with one report (Location `0x6493948`).
pub fn credit_cumulative(
    volumes: &mut TokenVolumes,
    key: u64,
    amount: u64,
    sink: &mut impl OverflowSink,
) {
    let cell = token_entry(volumes, key);
    cell.cumulative = match cell.cumulative.checked_add(amount) {
        Some(sum) => sum,
        None => {
            sink.report(OverflowKind::UnsignedAdd);
            u64::MAX
        }
    };
}

/// `0x3c1a250`'s ledger step as seen from word 0: nothing for an amount of 0, otherwise the
/// cell is taken (and created) while word 0 is unchanged.
pub fn touch_for_credit(volumes: &mut TokenVolumes, key: u64, amount: u64) {
    if amount != 0 {
        token_entry(volumes, key);
    }
}
