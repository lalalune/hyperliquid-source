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
        self.rows.predecessor(self.anchor, clock)
    }
}

impl<V> HistoryRows<V> {
    fn predecessor(&self, anchor: u64, clock: u64) -> Option<(&u64, &V)> {
        let cutoff = if clock < anchor.saturating_add(2_000) {
            anchor
        } else {
            anchor.max(clock - 200)
        };
        match self {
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
        self.insert_round(round, value, true);
    }

    fn insert_round(&mut self, round: u64, value: V, replace: bool) {
        self.compact();
        if let Self::Ring(rows) = self {
            match rows.binary_search_by_key(&round, |entry| entry.0) {
                Ok(i) => {
                    if replace {
                        rows[i].1 = value;
                    }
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
            if replace {
                tree.insert(round, value);
            } else {
                tree.entry(round).or_insert(value);
            }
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
    pub fn latest_round(&self) -> Option<u64> {
        self.rows.latest_round()
    }
}

impl<V> HistoryRows<V> {
    fn latest_round(&self) -> Option<u64> {
        match self {
            HistoryRows::Ring(rows) => rows.back().map(|row| row.0),
            HistoryRows::Tree(rows) => rows.last_key_value().map(|(&key, _)| key),
        }
    }
}

/// History portion of end_block (0x3c3fb1f onwards). The jail tracker
/// has its own interval, retention and separately supplied anchor.
pub struct StakingHistories {
    pub jailed: HistoryRows<std::collections::BTreeSet<crate::Address>>,
    pub jail_policy: super::membership::HistoryPolicy,
    pub stakes: StakeHistory<super::membership::StakeRow>,
    pub stake_policy: super::membership::HistoryPolicy,
}

impl StakingHistories {
    /// Project retained signer sets into the validator-set lookup at 0x595c53c.
    /// Use the jail anchor from restore, even if the stake anchor differs.
    /// A miss carries the requested round (tag 0x28), not the lagged cutoff.
    pub fn jailed_at(
        &self,
        jail_anchor: u64,
        committed_round: u64,
    ) -> Result<&std::collections::BTreeSet<crate::Address>, u64> {
        self.jailed
            .predecessor(jail_anchor, committed_round)
            .map(|(_, signers)| signers)
            .ok_or(committed_round)
    }

    pub fn tick(
        &mut self,
        state: &mut crate::ValidatorLifecycleState,
        round: u64,
        clock: u64,
        limit: Option<usize>,
        live: &crate::DelegationState,
    ) {
        // 0x420bcdb..0x420bcfa. An early return from the jail tracker
        // skips even eviction, but the stake tracker still runs.
        let last = self.jailed.latest_round();
        if last.is_none_or(|key| round >= key.saturating_add(self.jail_policy.interval)) {
            self.jailed.upsert(round, state.jailed_signers.clone());
            self.jailed.retain_latest(self.jail_policy.capacity);
        }
        self.stakes
            .tick_retirements(state, self.stake_policy, round, clock, limit, live);
    }
}

impl StakingHistories {
    /// Staking projection of successful hard-fork load (0x3c12910..0x3c1294b).
    /// The caller holds the jail anchor at staking +0x170 separately.
    /// Both captures bypass the normal periods. Running the end-block tick
    /// here would also expire retired signers before the next block.
    pub fn restore_at_fork(
        &mut self,
        state: &mut crate::ValidatorLifecycleState,
        jail_anchor: &mut u64,
        round: u64,
        limit: Option<usize>,
        live: &crate::DelegationState,
    ) {
        self.stakes.anchor = round;
        self.stakes
            .capture(round, limit, live, self.stake_policy.capacity);
        state.restore_jailed_signers();
        *jail_anchor = round;
        self.jailed.upsert(round, state.jailed_signers.clone());
        self.jailed.retain_latest(self.jail_policy.capacity);
    }
}

impl StakeHistory<super::membership::ExecutionStakeRow> {
    /// 0x420b9c0 captures the member set at +0x30 together with the active
    /// stakes. The caller supplies that set separately from live profiles.
    pub fn capture_execution(
        &mut self,
        round: u64,
        limit: Option<usize>,
        live: &crate::DelegationState,
        members: &std::collections::BTreeSet<crate::Address>,
        capacity: usize,
    ) {
        let row = super::membership::ExecutionStakeRow {
            stake: super::membership::StakeRow {
                limit,
                active: live.active_stakes.clone(),
            },
            members: members.clone(),
        };
        self.rows.upsert(round, row);
        self.rows.retain_latest(capacity);
    }

    /// Second history at 0x2af69d8. The optional bound is exclusive and
    /// unrelated to the lagged lookup clock. Preserve newest-first order.
    pub fn execution_updates(
        &self,
        after: Option<u64>,
        state: &crate::ValidatorLifecycleState,
        live: &crate::DelegationState,
    ) -> Vec<(u64, super::membership::ExecutionSigners)> {
        let mut updates = Vec::new();
        let mut visit = |round, row: &super::membership::ExecutionStakeRow| {
            if after.is_some_and(|bound| round <= bound) {
                return false;
            }
            // Test the source count before ranking, capping or adding bonuses.
            if !row.stake.active.is_empty() {
                updates.push((round, row.project(state, live)));
            }
            true
        };
        match &self.rows {
            HistoryRows::Ring(rows) => {
                rows.iter().rev().all(|(key, row)| visit(*key, row));
            }
            HistoryRows::Tree(rows) => {
                rows.iter().rev().all(|(key, row)| visit(*key, row));
            }
        }
        updates
    }
}

/// The first two vectors returned by 0x2af6580, both newest first.
pub struct ExecutionBatch {
    pub jailed: Vec<(u64, std::collections::BTreeSet<crate::Address>)>,
    pub stakes: Vec<(u64, super::membership::ExecutionSigners)>,
}

impl StakeHistory<super::membership::ExecutionStakeRow> {
    /// A single option selects full or incremental publication for both
    /// histories. The two exclusive bounds are (jail round, stake round).
    pub fn execution_batch(
        &self,
        jailed: &HistoryRows<std::collections::BTreeSet<crate::Address>>,
        after: Option<(u64, u64)>,
        state: &crate::ValidatorLifecycleState,
        live: &crate::DelegationState,
    ) -> ExecutionBatch {
        // An empty jail set clears a previous snapshot and must be emitted.
        let include = |round| after.is_none_or(|(bound, _)| round > bound);
        let jailed = match jailed {
            HistoryRows::Ring(rows) => rows
                .iter()
                .rev()
                .take_while(|(key, _)| include(*key))
                .cloned()
                .collect(),
            HistoryRows::Tree(rows) => rows
                .iter()
                .rev()
                .take_while(|(key, _)| include(**key))
                .map(|(&key, set)| (key, set.clone()))
                .collect(),
        };
        ExecutionBatch {
            jailed,
            stakes: self.execution_updates(after.map(|(_, round)| round), state, live),
        }
    }
}

/// History fields at validator-set offsets 0 and 0x28. Anchors are
/// supplied by the caller and stay independent of received rounds.
pub struct ValidatorHistories {
    pub stakes: StakeHistory<super::membership::ExecutionSigners>,
    pub jailed: StakeHistory<std::collections::BTreeSet<crate::Address>>,
}

impl ValidatorHistories {
    /// 0x2cbff8b and 0x2cbffa5. Occupied rounds retain the original
    /// payload. Trim each history once after processing its entire vector.
    pub fn receive(&mut self, batch: ExecutionBatch) {
        self.jailed.rows.receive(batch.jailed);
        self.stakes.rows.receive(batch.stakes);
    }
}

impl<V> HistoryRows<V> {
    fn receive(&mut self, updates: Vec<(u64, V)>) {
        for (round, value) in updates {
            self.insert_round(round, value, false);
        }
        self.retain_latest(30);
    }
}
