//! Timeout verification at 0x5960390 for initialized VecDeque snapshots.
use crate::TimeoutRow;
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
    mut lookup: [u8; 72],
    slots: &[[u8; 104]],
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
    let cap = word(104);
    let base = word(112);
    let head = word(120);
    let live = word(128);
    if cap != slots.len() as u64 || (live != 0 && base == 0) {
        return None;
    }
    let rows = TimeoutRow::from_ring(slots, head as usize, live as usize)?;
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
    let mut iter = [0; 72];
    for (slot, x) in iter
        .chunks_exact_mut(8)
        .zip([2, a, a, b, b, 0, end, base, available])
    {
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
