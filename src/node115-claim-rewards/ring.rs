//! Physical ring adapter for a single, already located ClaimRewards ledger.
extern crate alloc;

use alloc::{collections::BTreeMap, vec::Vec};
use node115_claim_rewards::{Fault, Metadata, Outcome, Row, claim};

/// Slots are seven initialized x86-64 words in physical buffer order.
/// Invalid descriptors return None before mutation. Empty rings ignore head.
/// Metadata faults retain previous payments, including across a wrap.
pub fn claim_ring(
    slots: &mut [[u64; 7]],
    head: usize,
    len: usize,
    metadata: &[Metadata],
) -> Option<Result<Outcome, Fault>> {
    if len > slots.len() || (len != 0 && head >= slots.len()) {
        return None;
    }
    let (prefix, suffix) = slots.split_at_mut(if len == 0 { 0 } else { head });
    let rows: Vec<Row> = suffix
        .iter()
        .chain(prefix.iter())
        .take(len)
        .map(|slot| Row {
            key: slot[0],
            pending: slot[2],
            claimed: slot[3],
        })
        .collect();

    // The physical lookup has already selected this user. The logical API
    // requires a map, so use a single private entry for the active spans.
    let user = [0; 20];
    let mut ledger = BTreeMap::from([(user, rows)]);
    let outcome = claim(&mut ledger, &user, metadata);
    // Copy back even on Err. A later metadata fault does not roll back.
    for (slot, row) in suffix.iter_mut().chain(prefix).zip(&ledger[&user]) {
        if slot[2] != row.pending {
            slot[2] = row.pending;
            slot[3] = row.claimed;
        }
    }
    Some(outcome)
}
