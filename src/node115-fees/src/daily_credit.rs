//! Write path of the two-lane daily volume windows of node #115.
//!
//! The perp volume writer `0x44896f0` gets the fill date's lane pair through
//! `0x3cd6230` + `0x3f18230` (user window, map value `+0x28`) and `0x3cd2dd0` +
//! `0x3f163b0` (DEX aggregate window, `+0x2f8`).
//! `RE-004-i3913-volume-writer-window-shapes` interprets both on deque and B-tree
//! windows. The read side is [`crate::daily_lanes`].

use std::collections::{BTreeMap, VecDeque};

use crate::daily_lanes::{DailyVolumes, Lanes};

/// A tree with fewer rows than this becomes a deque first (`0x3cd625d` `cmp $0x20` / `setb`),
/// whether or not the date is present.
pub const TREE_TO_RING_BELOW: usize = 32;

/// A deque that lacks the date and holds at least this many rows becomes a tree
/// (`0x3cd639b` `cmpq $0x3f` / `jbe`).
pub const RING_TO_TREE_AT: usize = 64;

/// The lane pair of `key`, created with zero lanes when absent.
pub fn day_entry<K: Ord + Copy>(rows: &mut DailyVolumes<K>, key: K) -> &mut Lanes {
    day_entry_with_limits(rows, key, TREE_TO_RING_BELOW, RING_TO_TREE_AT)
}

/// [`day_entry`] with the two representation limits as parameters.
pub fn day_entry_with_limits<K: Ord + Copy>(
    rows: &mut DailyVolumes<K>,
    key: K,
    tree_to_ring_below: usize,
    ring_to_tree_at: usize,
) -> &mut Lanes {
    if let DailyVolumes::Tree(tree) = rows
        && tree.len() < tree_to_ring_below
    {
        let ring: VecDeque<_> = std::mem::take(tree).into_iter().collect();
        *rows = DailyVolumes::Ring(ring);
    }
    let mut promote: Option<BTreeMap<K, Lanes>> = None;
    let slot = match &mut *rows {
        DailyVolumes::Ring(ring) => match ring.binary_search_by(|row| row.0.cmp(&key)) {
            Ok(at) => Some(at),
            Err(at) if ring.len() < ring_to_tree_at => {
                ring.insert(at, (key, (0, 0)));
                Some(at)
            }
            Err(_) => {
                promote = Some(std::mem::take(ring).into_iter().collect());
                None
            }
        },
        DailyVolumes::Tree(_) => None,
    };
    if let Some(tree) = promote {
        *rows = DailyVolumes::Tree(tree);
    }
    match (rows, slot) {
        (DailyVolumes::Ring(ring), Some(at)) => &mut ring[at].1,
        (DailyVolumes::Tree(tree), None) => tree.entry(key).or_insert((0, 0)),
        _ => unreachable!("a ring always yields an index and a tree never does"),
    }
}
