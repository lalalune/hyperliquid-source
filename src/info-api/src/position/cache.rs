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
