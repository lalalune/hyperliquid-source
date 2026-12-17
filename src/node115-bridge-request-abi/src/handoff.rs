use crate::{withdrawal_reply, WithdrawalKeys};

/// Logical keys and byte images at the call to 0x368acd0. The byte arrays
/// are independent native arguments, not a contiguous wire format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawalInputs {
    pub keys: WithdrawalKeys,
    pub tagged: [u8; 33],
    pub auxiliary: [u8; 72],
}

/// Prepare the normal tag-5 continuation from initialized snapshots.
/// Assumes stable input through the first helper. The caller supplies its
/// result, the later helper and the logical paired membership check.
/// None records the early exit in output. Some stops before mutation.
pub fn prepare_withdrawal(
    input: &[u8; 128],
    expected: &[u8; 20],
    first: &[u8; 21],
    second: impl FnOnce() -> [u8; 112],
    contains_pair: impl FnOnce(&WithdrawalKeys) -> bool,
    output: &mut [u8; 112],
) -> Option<WithdrawalInputs> {
    prepare_with_reply(input, expected, |_| *first, second, contains_pair, output)
}

pub(crate) fn prepare_with_reply(
    input: &[u8; 128],
    expected: &[u8; 20],
    first: impl FnOnce(&WithdrawalKeys) -> [u8; 21],
    second: impl FnOnce() -> [u8; 112],
    contains_pair: impl FnOnce(&WithdrawalKeys) -> bool,
    output: &mut [u8; 112],
) -> Option<WithdrawalInputs> {
    let keys = match WithdrawalKeys::from_caller(input) {
        Ok(keys) => keys,
        Err(error) => {
            output[..2].copy_from_slice(&error.tag.to_le_bytes());
            output[8..16].copy_from_slice(&error.scalar0.to_le_bytes());
            return None;
        }
    };
    let payload = withdrawal_reply(expected, &first(&keys), second, output)?;
    if !contains_pair(&keys) {
        output[..2].copy_from_slice(&0x94u16.to_le_bytes());
        return None;
    }
    let mut tagged = [0; 33];
    tagged[0] = 1;
    tagged[1..].copy_from_slice(&payload);
    Some(WithdrawalInputs {
        keys,
        tagged,
        auxiliary: input[16..88].try_into().unwrap(),
    })
}

/// Internal result of the paired hit path, separate from the wrapper tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionUpdate {
    SignerMissing,
    Conflict,
    Updated,
    Selected,
}

impl WithdrawalInputs {
    /// Complete a prepared tag-one withdrawal on a stable pair hit.
    /// Supply the selection for this outer key and the signature store for
    /// this exact pair. The predicates model membership in a resolved history entry
    /// and the read-only threshold helper.
    /// The tracker clone used for cleanup is outside this projection.
    pub fn apply_paired(
        &self,
        selection: &mut Option<crate::WithdrawalKey>,
        store: &mut crate::WithdrawalStore,
        contains_signer: impl FnOnce(&[u8; 32]) -> bool,
        mut threshold: impl FnMut(&crate::WithdrawalStore) -> bool,
        output: &mut [u8; 112],
    ) -> Option<SelectionUpdate> {
        if self.tagged[0] != 1 {
            return None;
        }
        let signer = self.tagged[1..].try_into().unwrap();
        let result = if !contains_signer(signer) {
            SelectionUpdate::SignerMissing
        } else if selection.is_some_and(|key| key != self.keys.nested) {
            SelectionUpdate::Conflict
        } else {
            let check_after = selection.is_none() && !threshold(store);
            // Both call sites discard the previous value.
            self.update_store(store, &mut [0; 80]);
            if check_after && threshold(store) {
                *selection = Some(self.keys.nested);
                SelectionUpdate::Selected
            } else {
                SelectionUpdate::Updated
            }
        };
        output[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        Some(result)
    }
}
