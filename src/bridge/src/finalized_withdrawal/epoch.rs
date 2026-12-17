//! Active epoch at Exchange +0x3f08 +0x58 for 0x2c02dd0.
use super::{ExchangeView, FreshWithdrawalState, LedgerSink, BRIDGE2_OK_DISCRIMINANT};
use crate::raw_signature_tracker::{ValidatorKey, VoteAuthority, VoteStep};
use crate::state::WithdrawalLookupError;
use node115_staking::{SnapshotStore, STATUS_MISSING_EPOCH, STATUS_NOT_VALIDATOR};
use std::collections::BTreeSet;

/// Initialized offline image of 0x36ca5b0. Only the status and (on success)
/// the key are consumed. The missing-epoch store at +8 is explicitly zero
/// in the target. Other inactive bytes are unspecified there.
fn signer_image(history: &SnapshotStore, signer: &[u8; 20]) -> [u8; 112] {
    let mut image = [0; 112];
    let status = match history.snapshot_for_epoch(history.active_epoch) {
        Err(_) => STATUS_MISSING_EPOCH,
        Ok(snapshot) => match snapshot.key_for_signer(signer) {
            None => STATUS_NOT_VALIDATOR,
            Some(key) => {
                image[2..34].copy_from_slice(&key);
                BRIDGE2_OK_DISCRIMINANT
            }
        },
    };
    image[..2].copy_from_slice(&status.to_le_bytes());
    image
}

impl VoteAuthority for SnapshotStore {
    fn active_member(&self, voter: &ValidatorKey) -> Option<bool> {
        let epoch = self.snapshot_for_epoch(self.active_epoch).ok()?;
        Some(epoch.signer_for_key(voter).is_some())
    }

    fn has_quorum(&self, voters: &BTreeSet<ValidatorKey>) -> bool {
        self.active_epoch_has_quorum(voters.iter().copied())
            .unwrap_or(false)
    }
}

impl FreshWithdrawalState {
    /// Resolve the action signer before request lookup. The same history
    /// reaches the tracker via R12 -> R9 at 0x44d7df2, including both
    /// quorum queries. Requires a valid snapshot with unique keys.
    pub fn finalize_signed(
        &mut self,
        input: &[u8; 88],
        exchange: &ExchangeView<'_>,
        signer: &[u8; 20],
        history: &SnapshotStore,
        sink: &mut impl LedgerSink,
    ) -> Result<VoteStep, WithdrawalLookupError> {
        self.finalize(
            input,
            exchange,
            || signer_image(history, signer),
            history,
            sink,
        )
    }
}
