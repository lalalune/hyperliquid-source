//! Node #115 arm 21 (`validator_l1_vote`): the entry checks of 0x285c300
//! (timed and recording copies 0x50a4f80 and 0x50a53b0) before the vote
//! reaches its handler 0x2bef7b0.
//!
//! The payload is `ValidatorL1VoteAction` at action +8. Variants 0..=6 are
//! D, Q, C, P, G, O, E. O is the dataful variant: its first word is at most
//! 0x800000000000000c (or the unused niche 0x8000000000000012); the others
//! carry the niche word 0x800000000000000d + variant. Evidence:
//! research/work-items/RE-010-node115-validator-l1-vote-behaviour.
use crate::selection::{load, ActionView, DispatchError};

/// Tag word of variant 0 (`D`); 0x285c314 + 0x1a.
pub const NICHE_BASE: u64 = 0x8000_0000_0000_000d;
/// D, P and G: a text above 100 bytes gives 0x158 (0x285c374, 0x285c407).
pub const LONG_TEXT_LIMIT: u64 = 100;
/// D, P and G: a text of 21..=100 bytes gives 0x155 (0x285c37e, 0x285c538).
pub const TEXT_LIMIT: u64 = 20;
/// C: the token name check 0x4308890 (slot 0x64e4e58) returns 0xfb.
pub const TOKEN_NAME_ERROR: u16 = 0xfb;

/// Variant index of the vote whose first word is `word` (the switch at
/// 0x285c321..0x285c346).
pub fn variant(word: u64) -> u8 {
    match word.wrapping_sub(NICHE_BASE) {
        index @ (0..=4 | 6) => index as u8,
        _ => 5,
    }
}

/// 0x4308890: one to six bytes, A..=Z, except that the last byte may also be
/// a digit when the name has at least two bytes.
pub fn token_name_valid(name: &[u8]) -> bool {
    let Some((last, head)) = name.split_last() else {
        return false;
    };
    name.len() <= 6
        && head.iter().all(u8::is_ascii_uppercase)
        && (last.is_ascii_uppercase() || !head.is_empty() && last.is_ascii_digit())
}

/// The entry's own outcomes for a vote at `action.bytes[8..]`. `Ok` means the
/// vote is passed on (strings cloned, Q and E copied, O converted by
/// 0x2938c20, which has no failure exit in the entry).
pub(crate) fn check_entry(action: &ActionView<'_>) -> Result<(), DispatchError> {
    match variant(load(action.bytes, 8, 8)?) {
        0 | 3 | 4 => {
            let length = load(action.bytes, 0x20, 8)?;
            if length > LONG_TEXT_LIMIT {
                return Err(DispatchError::Rejected(0x158));
            }
            if length > TEXT_LIMIT {
                return Err(DispatchError::Rejected(0x155));
            }
            action.detached_string(0x10, length, TEXT_LIMIT)?;
            Ok(())
        }
        2 => {
            let length = load(action.bytes, 0x20, 8)?;
            // The name check runs before any length check; it reads the bytes only
            // for one to six of them.
            let name = if (1..=6).contains(&length) {
                action.detached_string(0x10, length, 6)?
            } else {
                &[]
            };
            if token_name_valid(name) {
                Ok(())
            } else {
                Err(DispatchError::Rejected(TOKEN_NAME_ERROR))
            }
        }
        _ => Ok(()),
    }
}
