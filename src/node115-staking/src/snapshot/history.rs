//! Predecessor lookup used by staking history (0x3be6f50).
use std::collections::{BTreeMap, VecDeque};

/// Ring keys must be strictly increasing in logical order, including at wrap.
pub enum HistoryRows<V> {
    Ring(VecDeque<(u64, V)>),
    Tree(BTreeMap<u64, V>),
}

/// The anchor is the word at history +0x20, separate from the query clock.
pub struct StakeHistory<V> {
    pub rows: HistoryRows<V>,
    pub anchor: u64,
}

impl<V> StakeHistory<V> {
    /// At the saturated activation boundary the lagged clock can still be
    /// behind the anchor. Never search below that floor.
    pub fn resolve(&self, clock: u64) -> Option<(&u64, &V)> {
        let cutoff = if clock < self.anchor.saturating_add(2_000) {
            self.anchor
        } else {
            self.anchor.max(clock - 200)
        };
        match &self.rows {
            HistoryRows::Tree(rows) => rows.range(..=cutoff).next_back(),
            HistoryRows::Ring(rows) => {
                let end = rows.partition_point(|(key, _)| *key <= cutoff);
                rows.range(..end)
                    .next_back()
                    .map(|(key, value)| (key, value))
            }
        }
    }
}
