//! Logical tag-one tracker through the owned return at 0x368b948.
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

/// Initialized fields of a selected tag-one return. The secondary store
/// is empty in this projection. No native pointers or padding are exposed.
#[derive(Debug, PartialEq, Eq)]
pub struct WithdrawalSelection {
    pub primary: WithdrawalStore,
    pub nested: WithdrawalKey,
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
        self.track_with_selection(request, history, epoch)
            .map(|(result, _)| result)
    }

    /// Retain the owned result of 0x368acd0. Only a new quorum crossing
    /// copies the updated pair. Later writes cannot mutate this snapshot.
    pub fn track_with_selection(
        &mut self,
        request: &WithdrawalInputs,
        history: &WithdrawalHistory,
        epoch: u64,
    ) -> Option<(TrackResult, Option<WithdrawalSelection>)> {
        if request.tagged[0] != 1 {
            return None;
        }
        let signer: &[u8; 32] = request.tagged[1..].try_into().unwrap();
        if !history
            .get(&epoch)
            .is_some_and(|entry| entry.contains_key(signer))
        {
            return Some((TrackResult::Pair(SelectionUpdate::SignerMissing), None));
        }
        let keys = request.keys;
        let outer = self.0.get(&keys.outer);
        if outer
            .and_then(|group| group.selection)
            .is_some_and(|selected| selected != keys.nested)
        {
            return Some((TrackResult::Pair(SelectionUpdate::Conflict), None));
        }
        if !outer.is_some_and(|group| group.pairs.contains_key(&keys.nested))
            && self.pending_votes(signer) >= 2200
        {
            return Some((TrackResult::LimitReached, None));
        }
        let group = self.0.entry(keys.outer).or_default();
        let store = group
            .pairs
            .entry(keys.nested)
            .or_insert_with(|| WithdrawalStore::Ring(Default::default()));
        let update = request.apply_withdrawal_history(
            &mut group.selection,
            store,
            history,
            epoch,
            &mut [0; 112],
        )?;
        let snapshot = (update == SelectionUpdate::Selected).then(|| WithdrawalSelection {
            nested: request.keys.nested,
            primary: match store {
                WithdrawalStore::Ring(rows) => WithdrawalStore::Ring(copy_primary(rows)),
                WithdrawalStore::Tree(rows) => WithdrawalStore::Tree(rows.clone()),
            },
        });
        Some((TrackResult::Pair(update), snapshot))
    }
}

use self::alloc::collections::VecDeque;
use crate::WithdrawalRow;

#[inline(never)]
fn copy_primary(rows: &VecDeque<WithdrawalRow>) -> VecDeque<WithdrawalRow> {
    rows.clone()
}

impl WithdrawalTracker {
    /// Normal tag-five wrapper at 0x44d7210 on a stable snapshot.
    /// The first callback models the intervening helpers from encoded ABI
    /// to initialized reply, including the earlier error mapped to tag 1.
    /// The second supplies the later helper reply. No signing is performed.
    /// None denotes a wrapper exit before tracking. Only output is native.
    pub fn process_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        first: impl FnOnce(&[u8; crate::ENCODED_LEN]) -> [u8; 21],
        second: impl FnOnce() -> [u8; 112],
        active: (&WithdrawalHistory, u64),
        output: &mut [u8; 112],
    ) -> Option<TrackResult> {
        let request = crate::handoff::prepare_with_reply(
            input,
            expected,
            |keys| {
                first(&crate::encode_request_withdrawal(
                    &keys.outer.address,
                    &keys.nested.address,
                    keys.nested.word,
                    keys.outer.word,
                ))
            },
            second,
            |keys| {
                self.0
                    .get(&keys.outer)
                    .is_some_and(|group| group.pairs.contains_key(&keys.nested))
            },
            output,
        )?;
        let (result, selection) = self.track_with_selection(&request, active.0, active.1)?;
        output[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        drop(selection);
        Some(result)
    }
}

impl WithdrawalTracker {
    /// Project the conversion return at 0x44d7353 onto the existing reply
    /// and tracker paths. Supply initialized snapshots, never native pointers.
    /// The encoder feeds a logical producer boundary spanning both calls.
    /// The error adapter receives the opaque three-word image by value.
    #[allow(clippy::too_many_arguments)]
    pub fn process_converted_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        convert: impl FnOnce(&[u8; crate::ENCODED_LEN]) -> [u8; 33],
        adapt_error: impl FnOnce([u8; 24]) -> u64,
        recover: impl FnOnce(&[u8; 72], &[u8; 32]) -> [u8; 21],
        second: impl FnOnce() -> [u8; 112],
        active: (&WithdrawalHistory, u64),
        output: &mut [u8; 112],
    ) -> Option<TrackResult> {
        self.process_withdrawal(
            input,
            expected,
            |encoded| {
                let converted = convert(encoded);
                if converted[0] == 1 {
                    let error = adapt_error(converted[8..32].try_into().unwrap());
                    // Only these fields are read at the common failure exit.
                    let mut reply = [0; 21];
                    reply[0] = 1;
                    reply[8..16].copy_from_slice(&error.to_le_bytes());
                    reply
                } else {
                    recover(
                        input[16..88].try_into().unwrap(),
                        converted[1..33].try_into().unwrap(),
                    )
                }
            },
            second,
            active,
            output,
        )
    }
}
