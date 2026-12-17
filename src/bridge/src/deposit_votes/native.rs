//! The deposit vote step at 0x44d6400, after caller authorization and
//! before crediting. See RE-011-node115-part-bridge-06-proof.

use crate::machine::{BRIDGE2_AMOUNT_EXCLUSIVE_MAX, BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE};
use crate::state::BRIDGE2_OK_DISCRIMINANT;

/// Bind voter and electorate in the store. The event is the 64-byte
/// native key, including its trailing padding, not its wire encoding.
pub trait DepositStore {
    /// Finished map at owner +0x160.
    fn finished(&self, event: &[u8; 64]) -> bool;
    /// Tracker +0x18, helper 0x3f0e280.
    fn reported(&self, event: &[u8; 64], amount: u64, user: &[u8; 20]) -> bool;
    /// 0x3f0e670 returns an opaque image even for a non-decision.
    fn vote(&mut self, event: &[u8; 64], amount: u64, user: &[u8; 20]) -> [u8; 96];
}

/// Apply the native stores to the first 104 bytes of the caller's result.
/// Preserve inactive fields, including on a late vote that the tracker accepts.
/// The action is the image at RDX. Owner +0x1d0 supplies the pruning bound.
pub fn vote_into(
    store: &mut impl DepositStore,
    last_pruned: u64,
    action: &[u8; 96],
    out: &mut [u8; 104],
) {
    let amount = u64::from_le_bytes(action[..8].try_into().unwrap());
    let event: &[u8; 64] = action[8..72].try_into().unwrap();
    let user = action[72..92].try_into().unwrap();
    let status = if amount >= BRIDGE2_AMOUNT_EXCLUSIVE_MAX {
        out[8..16].copy_from_slice(&amount.to_le_bytes());
        BRIDGE2_ERR_AMOUNT_OUT_OF_RANGE
    } else if event[56] != 0 {
        out[2..4].copy_from_slice(&[0, event[56]]);
        0x39
    } else if u64::from_le_bytes(event[..8].try_into().unwrap()) <= last_pruned {
        0x2f
    } else if store.finished(event) {
        if store.reported(event, amount, user) {
            store.vote(event, amount, user);
            out[64] = 6;
            BRIDGE2_OK_DISCRIMINANT
        } else {
            0x2e
        }
    } else {
        out[8..].copy_from_slice(&store.vote(event, amount, user));
        BRIDGE2_OK_DISCRIMINANT
    };
    out[..2].copy_from_slice(&status.to_le_bytes());
}
