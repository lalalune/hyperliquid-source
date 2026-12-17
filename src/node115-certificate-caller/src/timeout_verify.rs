//! Timeout verification at 0x5960390 for initialized ring and tree snapshots.
use crate::{TimeoutChild, TimeoutRow, timeout_scheduled_bridge};
use node115_nested_certificate_decision::{
    Context, StakeSetProvider, quorum::quorum, stake::StakeSet,
};
use std::collections::BTreeSet;

/// Use as the timeout hook for replay_rules. The context, provider and
/// high QC callback must use the same state snapshot. Supply initial TC
/// lookup scratch and the native producer reduction as an in-place hook.
/// None indicates inconsistent host storage, outside the target result ABI.
#[allow(clippy::too_many_arguments)]
pub fn replay_timeout_ring(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    lookup: [u8; 72],
    slots: &[[u8; 104]],
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    reduce: impl FnOnce(&mut [u8; 72], &StakeSet, [u64; 2], u64, &[TimeoutRow]),
) -> Option<()> {
    verify(
        out,
        tc,
        state,
        context,
        provider,
        lookup,
        Storage::Ring(slots),
        high,
        reduce,
    )
}

/// Tree counterpart to replay_timeout_ring. The TC root and all links use
/// TimeoutRow::from_tree's one-based handles, including those left in out.
#[allow(clippy::too_many_arguments)]
pub fn replay_timeout_tree(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    lookup: [u8; 72],
    nodes: &[&[u8]],
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    reduce: impl FnOnce(&mut [u8; 72], &StakeSet, [u64; 2], u64, &[TimeoutRow]),
) -> Option<()> {
    verify(
        out,
        tc,
        state,
        context,
        provider,
        lookup,
        Storage::Tree(nodes),
        high,
        reduce,
    )
}

enum Storage<'a> {
    Ring(&'a [[u8; 104]]),
    Tree(&'a [&'a [u8]]),
}

impl Storage<'_> {
    fn project(self, descriptor: [u64; 4]) -> Option<(Vec<TimeoutRow>, [u64; 9])> {
        let [cap, base, head, live] = descriptor;
        let slots = match self {
            Self::Tree(nodes) => {
                if cap != 1 << 63 {
                    return None;
                }
                let rows =
                    TimeoutRow::from_tree(nodes, base as usize, head as usize, live as usize)?;
                if live == 0 {
                    return Some((rows, [0; 9]));
                }
                // After a complete in-order walk the cursor sits past the
                // final leaf. The zero-count probe at 0x51354a8 writes nothing.
                let mut id = base;
                for depth in 0..=head {
                    let node = nodes[id as usize - 1];
                    let len = u16::from_le_bytes(node[0x456..0x458].try_into().unwrap());
                    if depth == head {
                        return Some((rows, [1, id, 0, len as u64, 1, 0, base, head, 0]));
                    }
                    let edge = 0x458 + 8 * len as usize;
                    id = u64::from_le_bytes(node[edge..edge + 8].try_into().unwrap());
                }
                unreachable!()
            }
            Self::Ring(slots) => slots,
        };
        if cap != slots.len() as u64 || (live != 0 && base == 0) {
            return None;
        }
        let rows = TimeoutRow::from_ring(slots, head as usize, live as usize)?;
        if live == 0 {
            return Some((rows, [0; 9]));
        }
        // 0x5960630 swaps the exhausted span with its successor. A wrap
        // requires two swaps, leaving the first endpoint in the active pair.
        let start = if head >= cap { head - cap } else { head };
        let available = cap - start;
        let end = base.checked_add((start + live.min(available)).checked_mul(104)?)?;
        let second = base.checked_add(live.saturating_sub(available).checked_mul(104)?)?;
        let (a, b) = if live > available {
            (end, second)
        } else {
            (base, end)
        };
        Some((rows, [2, a, a, b, b, 0, end, base, available]))
    }
}

#[allow(clippy::too_many_arguments)]
fn verify(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    mut lookup: [u8; 72],
    storage: Storage<'_>,
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    reduce: impl FnOnce(&mut [u8; 72], &StakeSet, [u64; 2], u64, &[TimeoutRow]),
) -> Option<()> {
    let word = |at: usize| u64::from_le_bytes(tc[at..at + 8].try_into().unwrap());
    let stake_round = word(64);
    let Some(set) = provider.stake_set(context, stake_round) else {
        lookup[0] = 40;
        lookup[8..16].copy_from_slice(&stake_round.to_le_bytes());
        *out = lookup;
        return Some(());
    };
    let (rows, cursor) = storage.project([word(104), word(112), word(120), word(128)])?;
    let mut keys = BTreeSet::new();
    for row in &rows {
        if !set.stakes.contains(&row.key) {
            lookup[0] = 44;
            lookup[1..21].copy_from_slice(&row.key);
            *out = lookup;
            return Some(());
        }
        keys.insert(row.key);
    }
    let Some(maximum) = rows.iter().map(|row| row.value).max() else {
        out[0] = 8;
        return Some(());
    };
    let round = word(136);
    if maximum != word(48) || maximum >= round {
        out[0] = 11;
        return Some(());
    }
    if !quorum(context.quorum_fraction_bits, set, &keys) {
        out[0] = 8;
        return Some(());
    }

    let mut iter = [0; 72];
    for (slot, x) in iter.chunks_exact_mut(8).zip(cursor) {
        slot.copy_from_slice(&x.to_le_bytes());
    }
    high(&mut iter, tc[..104].try_into().unwrap(), state);
    if iter[0] != 46 {
        *out = iter;
    } else {
        reduce(out, set, context.pair, round, &rows);
    }
    Some(())
}

/// Replay the outer inline join when the current worker reclaims the queued
/// job (0x59df3b5). The bridge receives the numeric snapshot address and
/// initialized rows for each uncancelled span, including an empty suffix.
/// It must return an ordinary TC bridge result (46 or cancellation error 9).
/// The two calls share the same stake and message context.
#[allow(clippy::too_many_arguments)]
pub fn replay_timeout_ring_join(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    lookup: [u8; 72],
    slots: &[[u8; 104]],
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    bridge: impl FnMut(&StakeSet, [u64; 2], u64, u64, &[TimeoutRow]) -> [u8; 72],
) -> Option<()> {
    replay_ring_order(
        out,
        tc,
        state,
        context,
        provider,
        lookup,
        slots,
        high,
        TimeoutChild::Reclaimed,
        bridge,
    )
}

/// Replay a wrapped or contiguous TC through recovery on a stable pool.
/// Supply the outer queued span's disposition separately from nested split
/// decisions. Each observed subtree finishes before its sibling starts.
/// Even when stolen, the outer job starts a fresh, unmigrated bridge.
#[allow(clippy::too_many_arguments)]
pub fn replay_timeout_scheduled_ring(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    lookup: [u8; 72],
    slots: &[[u8; 104]],
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    outer: TimeoutChild,
    curve: &impl node115_nested_certificate_decision::recover::Secp256k1,
    workers: usize,
    schedule: impl FnMut(u64, usize) -> TimeoutChild,
    scratch: impl FnMut(u64, usize) -> [u8; 72],
) -> Option<()> {
    replay_ring_order(
        out,
        tc,
        state,
        context,
        provider,
        lookup,
        slots,
        high,
        outer,
        timeout_scheduled_bridge(curve, workers, schedule, scratch),
    )
}

#[allow(clippy::too_many_arguments)]
fn replay_ring_order(
    out: &mut [u8; 72],
    tc: &[u8; 144],
    state: u64,
    context: &Context,
    provider: &impl StakeSetProvider,
    lookup: [u8; 72],
    slots: &[[u8; 104]],
    high: impl FnOnce(&mut [u8; 72], &[u8; 104], u64),
    outer: TimeoutChild,
    mut bridge: impl FnMut(&StakeSet, [u64; 2], u64, u64, &[TimeoutRow]) -> [u8; 72],
) -> Option<()> {
    replay_timeout_ring(
        out,
        tc,
        state,
        context,
        provider,
        lookup,
        slots,
        high,
        |out, set, pair, round, rows| {
            // Admission checked nonempty storage, head and both endpoints.
            let base = u64::from_le_bytes(tc[112..120].try_into().unwrap());
            let head = usize::from_le_bytes(tc[120..128].try_into().unwrap());
            let start = head % slots.len();
            let (first, second) = rows.split_at(rows.len().min(slots.len() - start));
            let mut spans = [(base + 104 * start as u64, first), (base, second)];
            if outer == TimeoutChild::StolenRightFirst {
                spans.reverse();
            }
            for (address, span) in spans {
                let result = bridge(set, pair, round, address, span);
                if result[0] != 46 {
                    // An earlier failure sets the shared byte. The other
                    // bridge then returns success without reading its rows.
                    *out = result;
                    return;
                }
            }
            out[0] = 46;
        },
    )
}
