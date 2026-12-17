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

impl<V> HistoryRows<V> {
    fn compact(&mut self) {
        if let Self::Tree(tree) = self
            && tree.len() < 32
        {
            *self = Self::Ring(std::mem::take(tree).into_iter().collect());
        }
    }

    // 0x3cdba10 checks the size before insertion. A hit never promotes.
    fn upsert(&mut self, round: u64, value: V) {
        self.compact();
        if let Self::Ring(rows) = self {
            match rows.binary_search_by_key(&round, |entry| entry.0) {
                Ok(i) => {
                    rows[i].1 = value;
                    return;
                }
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (round, value));
                    return;
                }
                Err(_) => *self = Self::Tree(rows.drain(..).collect()),
            }
        }
        if let Self::Tree(tree) = self {
            tree.insert(round, value);
        }
    }

    // 0x3ceb5a0 rechecks the lower threshold after removing the first key.
    fn retain_latest(&mut self, capacity: usize) {
        loop {
            match self {
                Self::Ring(rows) => {
                    rows.drain(..rows.len().saturating_sub(capacity));
                    return;
                }
                Self::Tree(tree) if tree.len() > capacity => {
                    tree.pop_first();
                    self.compact();
                }
                Self::Tree(_) => return,
            }
        }
    }
}

impl StakeHistory<super::membership::StakeRow> {
    /// 0x420b9c0, projected onto fields consumed by signer selection.
    /// The validator limit belongs to the row, retention to the history.
    pub fn capture(
        &mut self,
        round: u64,
        limit: Option<usize>,
        live: &crate::DelegationState,
        capacity: usize,
    ) {
        let row = super::membership::StakeRow {
            limit,
            active: live.active_stakes.clone(),
        };
        self.rows.upsert(round, row);
        self.rows.retain_latest(capacity);
    }
}

impl<V> StakeHistory<V> {
    pub(crate) fn latest_round(&self) -> Option<u64> {
        match &self.rows {
            HistoryRows::Ring(rows) => rows.back().map(|row| row.0),
            HistoryRows::Tree(rows) => rows.last_key_value().map(|(&key, _)| key),
        }
    }
}
