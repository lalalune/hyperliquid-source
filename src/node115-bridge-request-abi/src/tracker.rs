//! Logical tag-one tracker through the selection write at 0x368b4be.
//! Only states with empty secondary stores are represented.
extern crate alloc;
use self::alloc::collections::BTreeMap;
use crate::{
    withdrawal_position, SelectionUpdate, WithdrawalHistory, WithdrawalInputs, WithdrawalKey,
    WithdrawalStore,
};

#[derive(Default, Debug, PartialEq, Eq)]
pub struct WithdrawalGroup {
    pub selection: Option<WithdrawalKey>,
    pub pairs: BTreeMap<WithdrawalKey, WithdrawalStore>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct WithdrawalTracker(pub BTreeMap<WithdrawalKey, WithdrawalGroup>);

#[derive(Debug, PartialEq, Eq)]
pub enum TrackResult {
    LimitReached,
    Pair(SelectionUpdate),
}

impl WithdrawalTracker {
    /// Count one vote per unselected pair containing this signer, including
    /// other pairs under an outer key that already has a selection.
    pub fn pending_votes(&self, signer: &[u8; 32]) -> usize {
        self.0.values().fold(0usize, |total, group| {
            let mut votes = 0;
            for (key, store) in &group.pairs {
                if Some(*key) == group.selection {
                    continue;
                }
                let present = match store {
                    WithdrawalStore::Ring(rows) => withdrawal_position(rows, signer).is_ok(),
                    WithdrawalStore::Tree(tree) => tree.contains_key(signer),
                };
                votes += usize::from(present);
            }
            total.saturating_add(votes)
        })
    }

    /// Direct tracker entry. The 0x44d7210 wrapper separately requires a
    /// pair hit before calling this function. None rejects unsupported tags.
    pub fn track(
        &mut self,
        request: &WithdrawalInputs,
        history: &WithdrawalHistory,
        epoch: u64,
    ) -> Option<TrackResult> {
        if request.tagged[0] != 1 {
            return None;
        }
        let signer: &[u8; 32] = request.tagged[1..].try_into().unwrap();
        if !history
            .get(&epoch)
            .is_some_and(|entry| entry.contains_key(signer))
        {
            return Some(TrackResult::Pair(SelectionUpdate::SignerMissing));
        }
        let keys = request.keys;
        let outer = self.0.get(&keys.outer);
        if outer
            .and_then(|group| group.selection)
            .is_some_and(|selected| selected != keys.nested)
        {
            return Some(TrackResult::Pair(SelectionUpdate::Conflict));
        }
        if !outer.is_some_and(|group| group.pairs.contains_key(&keys.nested))
            && self.pending_votes(signer) >= 2200
        {
            return Some(TrackResult::LimitReached);
        }
        let group = self.0.entry(keys.outer).or_default();
        let store = group
            .pairs
            .entry(keys.nested)
            .or_insert_with(|| WithdrawalStore::Ring(Default::default()));
        request
            .apply_withdrawal_history(&mut group.selection, store, history, epoch, &mut [0; 112])
            .map(TrackResult::Pair)
    }
}
