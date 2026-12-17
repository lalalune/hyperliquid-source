//! Ordinary single-lane TC verification through 0x5942cc0.
use crate::TimeoutRow;
use node115_nested_certificate_decision::{
    digest::{PREFIX, put_varint},
    keccak::keccak256,
    recover::{Secp256k1, recover_address},
    stake::StakeSet,
};

/// Reduction hook for replay_timeout_ring and replay_timeout_tree when one
/// initially successful lane consumes the rows in order without cancellation.
/// Supply the initialized per-row result slot (distinct from the caller
/// destination). A failure forwards the slot, including its untouched tail.
/// No ordering guarantee across native lanes is implied.
pub fn timeout_lane<C: Secp256k1>(
    curve: &C,
    mut scratch: [u8; 72],
) -> impl FnOnce(&mut [u8; 72], &StakeSet, [u64; 2], u64, &[TimeoutRow]) + '_ {
    move |out, set, pair, round, rows| {
        for row in rows {
            if !set.stakes.contains(&row.key)
                || recover_address(curve, &row.signature, &timeout_digest(pair, round, row)).ok()
                    != Some(row.key)
            {
                scratch[0] = 9;
                *out = scratch;
                return;
            }
        }
        out[0] = 46;
    }
}

fn timeout_digest(pair: [u64; 2], round: u64, row: &TimeoutRow) -> [u8; 32] {
    // 0x5967d90 writes the signer before the four words despite its
    // position at +32 in the temporary payload.
    let mut preimage = PREFIX.to_vec();
    preimage.push(2);
    preimage.extend_from_slice(&row.key);
    for x in [pair[0], pair[1], round, row.value] {
        put_varint(&mut preimage, x);
    }
    keccak256(&preimage)
}

/// Bridge for replay_timeout_ring_join on a stable worker pool when every
/// queued child is reclaimed locally. Supply the observed pool size and
/// initialized scratch for each reached nonempty fold by (start VA, count).
/// Success exposes only the tag to the join. Failure forwards all 72 bytes.
pub fn timeout_local_bridge<'a>(
    curve: &'a impl Secp256k1,
    workers: usize,
    mut scratch: impl FnMut(u64, usize) -> [u8; 72] + 'a,
) -> impl FnMut(&StakeSet, [u64; 2], u64, u64, &[TimeoutRow]) -> [u8; 72] + 'a {
    move |set, pair, round, base, rows| {
        let mut result = [0; 72];
        result[0] = 46;
        if !rows.is_empty() {
            fold_spans(base, rows, workers, &mut |address, span| {
                timeout_lane(curve, scratch(address, span.len()))(
                    &mut result,
                    set,
                    pair,
                    round,
                    span,
                );
                result[0] == 46
            });
        }
        result
    }
}

// 0x59e4f36 and 0x5446907 reenter with migrated=0 and the same
// halved budget. A failed local fold cancels all pending siblings.
fn fold_spans(
    base: u64,
    rows: &[TimeoutRow],
    budget: usize,
    fold: &mut impl FnMut(u64, &[TimeoutRow]) -> bool,
) -> bool {
    if rows.len() < 2 || budget == 0 {
        return fold(base, rows);
    }
    let half = rows.len() / 2;
    let (left, right) = rows.split_at(half);
    fold_spans(base, left, budget / 2, fold)
        && fold_spans(base + 104 * half as u64, right, budget / 2, fold)
}
