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
    let keys = match WithdrawalKeys::from_caller(input) {
        Ok(keys) => keys,
        Err(error) => {
            output[..2].copy_from_slice(&error.tag.to_le_bytes());
            output[8..16].copy_from_slice(&error.scalar0.to_le_bytes());
            return None;
        }
    };
    let payload = withdrawal_reply(expected, first, second, output)?;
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
