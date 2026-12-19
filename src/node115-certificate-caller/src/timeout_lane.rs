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
    scratch: impl FnMut(u64, usize) -> [u8; 72] + 'a,
) -> impl FnMut(&StakeSet, [u64; 2], u64, u64, &[TimeoutRow]) -> [u8; 72] + 'a {
    timeout_scheduled_bridge(curve, workers, |_, _| TimeoutChild::Reclaimed, scratch)
}

/// Observed disposition of a queued right span. Both stolen cases assume
/// one subtree completes before the other's first cancellation load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutChild {
    Reclaimed,
    StolenLeftFirst,
    StolenRightFirst,
}

/// Replay nested steals inside one inline bridge on a stable pool.
/// For each split supply the disposition by queued (address, count).
/// The caller supplies a feasible serialized schedule, never overlapping
/// recoveries. The initial bridge has not migrated.
pub fn timeout_scheduled_bridge<'a>(
    curve: &'a impl Secp256k1,
    workers: usize,
    mut schedule: impl FnMut(u64, usize) -> TimeoutChild + 'a,
    mut scratch: impl FnMut(u64, usize) -> [u8; 72] + 'a,
) -> impl FnMut(&StakeSet, [u64; 2], u64, u64, &[TimeoutRow]) -> [u8; 72] + 'a {
    move |set, pair, round, base, rows| {
        let mut result = [0; 72];
        result[0] = 46;
        if !rows.is_empty() {
            fold_spans(
                base,
                rows,
                workers,
                workers,
                false,
                &mut schedule,
                &mut |address, span| {
                    timeout_lane(curve, scratch(address, span.len()))(
                        &mut result,
                        set,
                        pair,
                        round,
                        span,
                    );
                    result[0] == 46
                },
            );
        }
        result
    }
}

fn fold_spans(
    base: u64,
    rows: &[TimeoutRow],
    workers: usize,
    budget: usize,
    migrated: bool,
    schedule: &mut impl FnMut(u64, usize) -> TimeoutChild,
    fold: &mut impl FnMut(u64, &[TimeoutRow]) -> bool,
) -> bool {
    if rows.len() < 2 || (budget == 0 && !migrated) {
        return fold(base, rows);
    }
    // The queued entry at 0x5664d78 sets DL even with exhausted budget.
    // 0x5b37d9c applies the unsigned maximum after halving.
    let child = (budget / 2).max(if migrated { workers } else { 0 });
    let half = rows.len() / 2;
    let (left, right) = rows.split_at(half);
    let Some(queued) = (half as u64)
        .checked_mul(104)
        .and_then(|offset| base.checked_add(offset))
    else {
        return fold(base, rows);
    };
    let disposition = schedule(queued, right.len());
    let direct = (base, left, false);
    let job = (queued, right, disposition != TimeoutChild::Reclaimed);
    let order = if disposition == TimeoutChild::StolenRightFirst {
        [job, direct]
    } else {
        [direct, job]
    };
    order.into_iter().all(|(address, span, stolen)| {
        fold_spans(address, span, workers, child, stolen, schedule, fold)
    })
}

/// Arguments to the allocation error handler on a null timeout payload.
#[derive(Debug, PartialEq, Eq)]
pub struct TimeoutAllocationFailure {
    pub alignment: usize,
    pub size: usize,
}

struct TimeoutPayload<'a, F: FnMut(&[u8; 56], &[u8; 72], u32)> {
    bytes: [u8; 56],
    slot: &'a mut [u8; 72],
    release: F,
}

impl<F: FnMut(&[u8; 56], &[u8; 72], u32)> Drop for TimeoutPayload<'_, F> {
    fn drop(&mut self) {
        (self.release)(&self.bytes, self.slot, 0);
    }
}

impl TimeoutRow {
    /// Replay one 0x5942cc0 invocation before lane reduction. Supply an
    /// initialized allocation snapshot (None models null). The verifier
    /// captures the stake set and returns AL. Release observes the payload,
    /// result slot at release time and EDX, and must not panic. An unwinding
    /// verifier propagates after cleanup. The allocation error is a terminal
    /// observation, not a native return to the folder.
    pub fn replay_timeout_payload(
        &self,
        slot: &mut [u8; 72],
        pair: [u64; 2],
        round: u64,
        allocation: Option<[u8; 56]>,
        verify: impl FnOnce(u64, &[u8; 56], &[u8; 20], &[u8; 65]) -> u8,
        release: impl FnMut(&[u8; 56], &[u8; 72], u32),
    ) -> Result<(), TimeoutAllocationFailure> {
        let mut payload = TimeoutPayload {
            bytes: allocation.ok_or(TimeoutAllocationFailure {
                alignment: 8,
                size: 56,
            })?,
            slot,
            release,
        };
        for (field, word) in payload.bytes[..32]
            .chunks_exact_mut(8)
            .zip([pair[0], pair[1], round, self.value])
        {
            field.copy_from_slice(&word.to_le_bytes());
        }
        payload.bytes[32..52].copy_from_slice(&self.key);
        let al = verify(2, &payload.bytes, &self.key, &self.signature);
        payload.slot[0] = if al == 0 { 9 } else { 46 };
        Ok(())
    }
}
