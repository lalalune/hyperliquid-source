//! Mode zero at #115 0x3beb7ba calls 0x3beb980 with the include flag clear.
use super::{context::word, descriptor::selected_rows, position_margin, CallerStop, TierStore};
use CallerStop::*;

pub(super) fn available<'a>(
    account: &[u8],
    context: &[u8],
    store: &TierStore<'_>,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let mut equity = word(account, 72)? as i64;
    let mut required = 0u64;
    let capacity = word(account, 0)?;
    if capacity == 1 << 63 {
        if word(account, 8)? == 0 {
            return Ok(equity);
        }
        return Err(CrossTree);
    }
    let count = word(account, 24)? as usize;
    if count == 0 {
        return Ok(equity);
    }
    let head = word(account, 16)? as usize;
    if count > capacity as usize || head >= capacity as usize {
        return Err(ContextSnapshot);
    }
    let slots = resolve(word(account, 8)?)
        .and_then(|s| s.as_chunks::<72>().0.get(..capacity as usize))
        .ok_or(ContextSnapshot)?;
    let (before, after) = slots.split_at(head);
    for slot in after.iter().chain(before).take(count) {
        let saved = &slot[8..];
        if saved[..4] != [0; 4] {
            continue;
        }
        let index = word(slot, 0)? % 10_000;
        if index >= word(context, 344)? {
            return Err(MarkIndex);
        }
        let marks = resolve(word(context, 336)?).ok_or(ContextSnapshot)?;
        let mark =
            i64::try_from(word(marks, 96 * index as usize + 32)?).map_err(|_| MarkOrProduct)?;
        let product = mark
            .checked_mul(word(saved, 16)? as i64)
            .ok_or(MarkOrProduct)?;
        let key = u32::from_le_bytes(saved[56..60].try_into().unwrap());
        let selected = store.select(key, resolve).map_err(Selection)?;
        let rows = selected_rows(selected, resolve).map_err(Tier)?;
        let margin = position_margin(&rows, product).map_err(Margin)?;
        equity = equity.saturating_add(product);
        required = required.saturating_add(margin.amount as u64);
    }
    // The sign check at 0x3beb7df follows the entire fold.
    let deduction = i64::try_from(required).map_err(|_| RequirementOverflow)?;
    Ok(equity.saturating_sub(deduction))
}
