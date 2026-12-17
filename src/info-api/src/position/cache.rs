//! Occupied group entries at #115 0x2db67b0 and 0x24226c0.
use super::{context::word, CallerStop, PositionContext, PositionScan};
use CallerStop::*;

impl PositionContext {
    /// Snapshot projection with the mode-zero group word already cached.
    /// The cache must belong to this user and have sorted unique keys.
    /// Misses require computation and insertion. Small trees require conversion.
    /// Neither operation is performed on the immutable input.
    pub fn project_cached<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        account_guard: u32,
        default_account: u64,
    ) -> Result<Option<PositionScan>, CallerStop> {
        self.with_account(
            position,
            asset,
            &resolve,
            account_guard,
            default_account,
            |_, cache, group, _| occupied(cache, group, &resolve),
        )
    }
}

fn occupied<'a>(
    cache: u64,
    group: u64,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let read = |addr| resolve(addr).filter(|_| addr != 0).ok_or(ContextSnapshot);
    let header = read(cache)?;
    let cap = word(header, 0)?;
    let mut addr = word(header, 8)?;
    let mut offset = word(header, 16)?;
    let count = word(header, 24)?;
    if cap != 1 << 63 {
        if count == 0 {
            return Err(GroupCacheMiss);
        }
        if count > cap || offset >= cap {
            return Err(ContextSnapshot);
        }
        let slots = read(addr)?
            .as_chunks::<16>()
            .0
            .get(..cap as usize)
            .ok_or(ContextSnapshot)?;
        let (left, right) = slots.split_at(offset as usize);
        let n = right.len().min(count as usize);
        let tail = &left[..count as usize - n];
        let key = |row: &[u8; 16]| u64::from_le_bytes(row[..8].try_into().unwrap());
        let run = if tail.first().is_some_and(|r| key(r) <= group) {
            tail
        } else {
            &right[..n]
        };
        let index = run
            .binary_search_by_key(&group, key)
            .map_err(|_| GroupCacheMiss)?;
        return Ok(word(&run[index], 8)? as i64);
    }
    if count < 32 {
        return Err(GroupCacheConversion);
    }
    if offset >= 64 {
        return Err(ContextSnapshot);
    }
    loop {
        let node = read(addr)?;
        let len = u16::from_le_bytes(
            *node
                .get(186..188)
                .and_then(|s| s.first_chunk())
                .ok_or(ContextSnapshot)?,
        ) as usize;
        if !(1..=11).contains(&len) {
            return Err(ContextSnapshot);
        }
        let mut i = 0;
        while i < len {
            let k = word(node, 8 + i * 8)?;
            if group == k {
                return Ok(word(node, 96 + i * 8)? as i64);
            }
            if group < k {
                break;
            }
            i += 1;
        }
        if offset == 0 {
            return Err(GroupCacheMiss);
        }
        offset -= 1;
        addr = word(node, 192 + i * 8)?;
    }
}

impl PositionContext {
    /// Include the early zero returns on a mode-zero cache miss. Resolve the
    /// initialized user default by ELF VA 0x64fd9b0, including its guard at +64.
    /// Assumes insertion succeeds. Projects one response without mutating storage.
    pub fn project_group_value<'a>(
        &self,
        position: &[u8; 60],
        asset: u64,
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
        account_guard: u32,
        default_account: u64,
    ) -> Result<Option<PositionScan>, CallerStop> {
        self.with_account(
            position,
            asset,
            &resolve,
            account_guard,
            default_account,
            |state, cache, group, user| match occupied(cache, group, &resolve) {
                Err(GroupCacheMiss) => {
                    miss_value(resolve(state).ok_or(ContextSnapshot)?, user, &resolve)
                }
                result => result,
            },
        )
    }
}

// 0x2a8a600 selects the 64-byte value at +8 of a 96-byte keyed row.
// Even a hit passes the initialization check for the fallback.
fn miss_value<'a>(
    state: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let selected = match word(state, 0x14e8)? {
        0 => None,
        1 => {
            let ptr = word(state, 0x14e0)?;
            if ptr == 0 {
                return Err(ContextSnapshot);
            }
            let row = resolve(ptr).ok_or(ContextSnapshot)?;
            (row.get(72..92).ok_or(ContextSnapshot)? == user).then_some(&row[8..])
        }
        _ => super::account::indexed_user(&state[0x14d8..], user, resolve)?.map(|row| &row[8..]),
    };
    let default = resolve(0x64fd9b0).ok_or(ContextSnapshot)?;
    if default.get(64..68).ok_or(ContextSnapshot)? != [0; 4] {
        return Err(UserInitialization);
    }
    let tag = *selected.unwrap_or(default).get(60).ok_or(ContextSnapshot)?;
    let flag = if tag == 4 { 0x7b8 } else { 0x7b9 };
    if tag < 2 || state[flag] & 1 != 0 {
        Ok(0)
    } else if tag == 2 {
        Err(GroupModeTwo)
    } else {
        Err(GroupAggregate)
    }
}
