//! Both #115 callers 0x3beb7cf and 0x447c421 exclude isolated positions.
use super::{context::word, descriptor::selected_rows, position_margin, CallerStop, TierStore};
use CallerStop::*;

pub(super) enum Requirement<'a> {
    Tiers(&'a TierStore<'a>),
    CappedDivisor(u8),
}

pub(super) fn available<'a>(
    account: &[u8],
    context: &[u8],
    requirement: Requirement<'_>,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let mut equity = word(account, 72)? as i64;
    let mut required = 0u64;
    let mut apply = |asset: u64, saved: &[u8]| {
        if saved[..4] != [0; 4] {
            return Ok(());
        }
        let index = asset % 10_000;
        if index >= word(context, 344)? {
            return Err(MarkIndex);
        }
        let marks = resolve(word(context, 336)?).ok_or(ContextSnapshot)?;
        let mark =
            i64::try_from(word(marks, 96 * index as usize + 32)?).map_err(|_| MarkOrProduct)?;
        let product = mark
            .checked_mul(word(saved, 16)? as i64)
            .ok_or(MarkOrProduct)?;
        let amount = match requirement {
            Requirement::Tiers(store) => {
                let key = u32::from_le_bytes(saved[56..60].try_into().unwrap());
                let selected = store.select(key, resolve).map_err(Selection)?;
                let rows = selected_rows(selected, resolve).map_err(Tier)?;
                position_margin(&rows, product).map_err(Margin)?.amount as u64
            }
            // 0x448b868 selects the unsigned minimum before either DIV.
            Requirement::CappedDivisor(cap) => {
                let divisor = u32::from_le_bytes(saved[4..8].try_into().unwrap());
                product
                    .unsigned_abs()
                    .checked_div(u64::from(divisor.min(u32::from(cap))))
                    .ok_or(ZeroDivisor)?
            }
        };
        equity = equity.saturating_add(product);
        required = required.saturating_add(amount);
        Ok(())
    };
    let capacity = word(account, 0)?;
    let mut count = word(account, 24)? as usize;
    if capacity == 1 << 63 {
        let root = word(account, 8)?;
        if root != 0 && count != 0 {
            let height = word(account, 16)?;
            if height >= 64 {
                return Err(CrossTree);
            }
            visit(root, height, None, &mut count, resolve, &mut apply)?;
            if count != 0 {
                return Err(CrossTree);
            }
        }
    } else if count != 0 {
        let head = word(account, 16)? as usize;
        if count > capacity as usize || head >= capacity as usize {
            return Err(ContextSnapshot);
        }
        let slots = resolve(word(account, 8)?)
            .and_then(|s| s.as_chunks::<72>().0.get(..capacity as usize))
            .ok_or(ContextSnapshot)?;
        let (before, after) = slots.split_at(head);
        for slot in after.iter().chain(before).take(count) {
            apply(word(slot, 0)?, &slot[8..])?;
        }
    }
    // The sign check at 0x3beb7df or 0x447c42c follows the entire fold.
    let deduction = i64::try_from(required).map_err(|_| RequirementOverflow)?;
    Ok(equity.saturating_sub(deduction))
}

// In-order equivalent of the leaf cursor and parent climb at 0x37c5ba0.
// Validate the reverse links the cursor uses before accepting a child.
fn visit<'a>(
    address: u64,
    height: u64,
    parent: Option<(u64, usize)>,
    remaining: &mut usize,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
    apply: &mut impl FnMut(u64, &[u8]) -> Result<(), CallerStop>,
) -> Result<(), CallerStop> {
    let node = resolve(address)
        .filter(|n| address != 0 && n.len() >= 804)
        .ok_or(CrossTree)?;
    let link = word(node, 704)?;
    if let Some((expected, edge)) = parent {
        if link != expected || u16::from_le_bytes([node[800], node[801]]) as usize != edge {
            return Err(CrossTree);
        }
    } else if link != 0 {
        return Err(CrossTree);
    }
    let len = u16::from_le_bytes([node[802], node[803]]) as usize;
    if !(1..=11).contains(&len) {
        return Err(CrossTree);
    }
    for i in 0..=len {
        if height != 0 {
            let child = word(node, 808 + i * 8).map_err(|_| CrossTree)?;
            visit(
                child,
                height - 1,
                Some((address, i)),
                remaining,
                resolve,
                apply,
            )?;
            if *remaining == 0 {
                break;
            }
        }
        if i < len {
            apply(word(node, 712 + i * 8)?, &node[i * 64..][..64])?;
            *remaining -= 1;
            if *remaining == 0 {
                break;
            }
        }
    }
    Ok(())
}
