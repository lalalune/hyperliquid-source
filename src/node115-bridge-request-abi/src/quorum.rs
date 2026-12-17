extern crate alloc;

use self::alloc::collections::BTreeMap;
use crate::{SelectionUpdate, WithdrawalInputs, WithdrawalKey, WithdrawalStore};

/// Projected active snapshot at 0x36c815e, after per-validator rollup.
/// The keys have no relationship to the auxiliary signature bytes.
pub type WithdrawalWeights = BTreeMap<[u8; 32], u64>;

impl WithdrawalStore {
    /// Normal return of 0x3686d90 with an empty secondary collection.
    /// As for update_store, ring keys must be sorted and unique.
    pub fn has_withdrawal_quorum(&self, weights: &WithdrawalWeights) -> bool {
        let add =
            |sum: u64, key: &[u8; 32]| sum.checked_add(weights.get(key).copied().unwrap_or(0));
        let selected = match self {
            Self::Ring(rows) => rows.iter().try_fold(0, |sum, row| add(sum, &row.0)),
            Self::Tree(tree) => tree.keys().try_fold(0, add),
        };
        let total = weights.values().copied().try_fold(0u64, u64::checked_add);
        matches!((selected, total), (Some(v), Some(t)) if 3 * u128::from(v) > 2 * u128::from(t))
    }
}

impl WithdrawalInputs {
    /// Apply a stable paired hit with the history entry for history+0x58.
    /// An absent entry skips mutation like a missing signer. The native
    /// diagnostic 0x9b is consumed internally and never replaces the wrapper
    /// tag. Assumes the secondary collection at store+0x20 is empty.
    pub fn apply_active_snapshot(
        &self,
        selection: &mut Option<WithdrawalKey>,
        store: &mut WithdrawalStore,
        active: Option<&WithdrawalWeights>,
        output: &mut [u8; 112],
    ) -> Option<SelectionUpdate> {
        self.apply_paired(
            selection,
            store,
            |key| active.is_some_and(|weights| weights.contains_key(key)),
            |rows| active.is_some_and(|weights| rows.has_withdrawal_quorum(weights)),
            output,
        )
    }
}
