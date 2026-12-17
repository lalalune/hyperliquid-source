//! Account selection and isolated mode of the available-margin call at #115 0x2f06639.
use super::{
    context::word, descriptor::selected_rows, position_margin, CallerStop, PositionContext,
    PositionScan,
};
use CallerStop::*;

impl PositionContext {
    /// Isolated-only entry point. See project_account for snapshot requirements.
    pub fn project_isolated<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        account_guard: u32,
        default_account: u64,
    ) -> Result<Option<PositionScan>, CallerStop> {
        if word(position, 16)? == 0 {
            return Ok(None);
        }
        if position[..4] == [0; 4] {
            return Err(CrossMode);
        }
        self.project_account(
            position,
            asset,
            resolve,
            account_guard,
            default_account,
            |_, _, _, _| unreachable!(),
        )
    }

    /// Resolve the stored account independently of the displayed position.
    /// Supply the guard at 0x64fdaf8 and relocated default at 0x64fda80.
    /// Requires sorted unique keys, addressable bucket words and controls,
    /// and normally returning saturation diagnostics. As in project(), mode_zero
    /// supplies the earlier caller word, independently of available margin.
    pub fn project_account<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        account_guard: u32,
        default_account: u64,
        mode_zero: impl FnOnce(u64, u64, u64, &[u8; 20]) -> i64,
    ) -> Result<Option<PositionScan>, CallerStop> {
        self.with_account(
            position,
            asset,
            resolve,
            account_guard,
            default_account,
            |s, d, g, u| Ok(mode_zero(s, d, g, u)),
        )
    }

    pub(super) fn with_account<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        account_guard: u32,
        default_account: u64,
        mode_zero: impl FnOnce(u64, u64, u64, &[u8; 20]) -> Result<i64, CallerStop>,
    ) -> Result<Option<PositionScan>, CallerStop> {
        self.with_available(
            position,
            asset,
            &resolve,
            mode_zero,
            |store, address, user, mark| {
                let read = |addr| resolve(addr).ok_or(ContextSnapshot);
                let context = read(address)?;
                let hit = match word(context, 0x70)? {
                    0 => None,
                    1 => {
                        let entry = read(word(context, 0x68)?)?;
                        (entry.get(128..148).ok_or(ContextSnapshot)? == user).then_some(entry)
                    }
                    _ => super::account::indexed(&context[96..], user, &resolve)?,
                };
                if account_guard != 0 {
                    return Err(AccountInitialization);
                }
                let account = match hit {
                    Some(a) => a,
                    None => read(default_account)?,
                };
                if position[..4] == [0; 4] {
                    return super::cross::available(account, context, store, &resolve);
                }
                let Some(saved) = lookup(account, asset, &resolve)? else {
                    return Ok(0);
                };
                let product = (word(saved, 16)? as i64)
                    .checked_mul(mark as i64)
                    .ok_or(MarkOrProduct)?;
                let key = u32::from_le_bytes(saved[56..60].try_into().unwrap());
                let selected = store.select(key, &resolve).map_err(Selection)?;
                let rows = selected_rows(selected, &resolve).map_err(Tier)?;
                let required = position_margin(&rows, product).map_err(Margin)?.amount;
                if saved[..4] != 1u32.to_le_bytes() {
                    return Err(ExpectedIsolated);
                }
                let equity = product.saturating_add(word(saved, 8)? as i64);
                Ok(equity.saturating_sub(required))
            },
        )
    }
}

fn lookup<'a>(
    account: &[u8],
    asset: u64,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, CallerStop> {
    let capacity = word(account, 0)?;
    let mut addr = word(account, 8)?;
    let mut offset = word(account, 16)?;
    if capacity != 1 << 63 {
        let count = word(account, 24)?;
        if count == 0 {
            return Ok(None);
        }
        if count > capacity || offset >= capacity {
            return Err(ContextSnapshot);
        }
        let slots = resolve(addr)
            .and_then(|s| s.as_chunks::<72>().0.get(..capacity as usize))
            .ok_or(ContextSnapshot)?;
        let (left, right) = slots.split_at(offset as usize);
        let first = count.min(right.len() as u64) as usize;
        let second = &left[..count as usize - first];
        let key = |s: &[u8; 72]| u64::from_le_bytes(s[..8].try_into().unwrap());
        let run = if second.first().is_some_and(|s| key(s) <= asset) {
            second
        } else {
            &right[..first]
        };
        return Ok(run
            .binary_search_by_key(&asset, key)
            .ok()
            .map(|i| &run[i][8..]));
    }
    if addr == 0 {
        return Ok(None);
    }
    if offset >= 64 {
        return Err(ContextSnapshot);
    }
    let mut path = Vec::new();
    loop {
        if addr == 0 || path.contains(&addr) {
            return Err(ContextSnapshot);
        }
        path.push(addr);
        let node = resolve(addr)
            .filter(|n| n.len() >= 0x328)
            .ok_or(ContextSnapshot)?;
        let count = u16::from_le_bytes([node[0x322], node[0x323]]) as usize;
        if count > 11 {
            return Err(ContextSnapshot);
        }
        let mut i = 0;
        while i < count {
            let key = word(node, 0x2c8 + i * 8)?;
            if key == asset {
                return Ok(Some(&node[i * 64..i * 64 + 64]));
            }
            if key > asset {
                break;
            }
            i += 1;
        }
        if offset == 0 {
            return Ok(None);
        }
        offset -= 1;
        addr = word(node, 0x328 + i * 8)?;
    }
}
