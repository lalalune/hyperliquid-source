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
    /// Include early zero returns and tag-two values on a miss. Resolve the
    /// initialized user default by ELF VA 0x64fd9b0, including its guard at +64.
    /// The token default at 0x64fd958 has its initialization guard at +80.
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
                Err(GroupCacheMiss) => miss_value(
                    resolve(state).ok_or(ContextSnapshot)?,
                    group,
                    user,
                    (account_guard, default_account),
                    &resolve,
                ),
                result => result,
            },
        )
    }
}

// 0x2a8a600 selects the 64-byte value at +8 of a 96-byte keyed row.
pub(crate) fn user_tag<'a>(
    state: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<u8>, CallerStop> {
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
    selected
        .map(|value| value.get(60).copied().ok_or(ContextSnapshot))
        .transpose()
}

// Even a hit passes the initialization check for the fallback.
fn miss_value<'a>(
    state: &[u8],
    group: u64,
    user: &[u8; 20],
    fallback: (u32, u64),
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let selected = user_tag(state, user, resolve)?;
    let default = resolve(0x64fd9b0).ok_or(ContextSnapshot)?;
    if default.get(64..68).ok_or(ContextSnapshot)? != [0; 4] {
        return Err(UserInitialization);
    }
    let tag = selected.unwrap_or(default[60]);
    let flag = if tag == 4 { 0x7b8 } else { 0x7b9 };
    if tag < 2 || state[flag] & 1 != 0 {
        Ok(0)
    } else if tag == 2 {
        mode_two(state, group, user, fallback, resolve)
    } else {
        Err(GroupAggregate)
    }
}

// 0x2a88a20 tail-calls 0x2a88650 with the selected token and a zero-token flag.
fn mode_two<'a>(
    state: &[u8],
    group: u64,
    user: &[u8; 20],
    fallback: (u32, u64),
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    if group == 0 {
        return Ok(0);
    }
    if group >= word(state, 0x1340)? {
        return Err(GroupIndex);
    }
    let base = word(state, 0x1338)?;
    let read = |p| resolve(p).filter(|_| p != 0).ok_or(ContextSnapshot);
    let selected = read(
        base.checked_add(group * 0x510)
            .filter(|_| base != 0)
            .ok_or(ContextSnapshot)?,
    )?;
    let token = word(selected, 88)?;
    let limit = if word(selected, 0x378)? == 1 << 63 {
        i64::MAX
    } else {
        let gross = word(selected, 0x488)? as i64;
        if gross < 0 {
            return Err(TokenLimit);
        }
        gross.saturating_sub(word(selected, 0x4a8)? as i64).max(0)
    };
    if token == 0 {
        if word(read(base)?, 88)? != 0 {
            // "token mismatch" diagnostic followed by zero at 0x2a8886e.
            return Ok(0);
        }
        let value = zero_token(read(base)?, user, fallback, resolve)?;
        return Ok(value.clamp(0, limit));
    }
    let map = &state[0x3f0..];
    let hit = match word(map, 16)? {
        0 => None,
        1 => {
            let row = read(word(map, 8)?)?;
            (row.get(88..108).ok_or(ContextSnapshot)? == user).then_some(row)
        }
        _ => super::account::probe::<112, 88>(map, user, resolve)?,
    };
    let default = read(0x64fd958)?;
    if default.get(80..84).ok_or(ContextSnapshot)? != [0; 4] {
        return Err(UserInitialization);
    }
    let header = hit.unwrap_or(default);
    let cap = word(header, 0)?;
    if cap == 1 << 63 {
        return token_tree(header, token, limit, resolve);
    }
    let len = word(header, 24)?;
    if len == 0 {
        return Ok(0);
    }
    let head = word(header, 16)?;
    if len > cap || head >= cap {
        return Err(ContextSnapshot);
    }
    let slots = read(word(header, 8)?)?
        .as_chunks::<32>()
        .0
        .get(..cap as usize)
        .ok_or(ContextSnapshot)?;
    // 0x45584b0 selects the wrapped suffix by its first unsigned key.
    let (prefix, rest) = slots.split_at(head as usize);
    let n = rest.len().min(len as usize);
    let suffix = &prefix[..len as usize - n];
    let key = |r: &[u8; 32]| u64::from_le_bytes(r[..8].try_into().unwrap());
    let run = if suffix.first().is_some_and(|r| key(r) <= token) {
        suffix
    } else {
        &rest[..n]
    };
    let Ok(i) = run.binary_search_by_key(&token, key) else {
        return Ok(0);
    };
    token_amount(&run[i][8..], limit)
}

fn token_amount(value: &[u8], limit: i64) -> Result<i64, CallerStop> {
    let delta = word(value, 0)?.saturating_sub(word(value, 8)?);
    Ok(((delta / 100) as i64).min(limit))
}

// 0x2a88793 searches keys separately from the 24-byte value array.
// Internal separators hold values too. Only a miss consumes a height level.
fn token_tree<'a>(
    header: &[u8],
    token: u64,
    limit: i64,
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let mut ptr = word(header, 8)?;
    if ptr == 0 {
        return Ok(0);
    }
    let mut height = word(header, 16)?;
    if height >= 64 {
        return Err(ContextSnapshot);
    }
    loop {
        let node = resolve(ptr).ok_or(ContextSnapshot)?;
        let count = u16::from_le_bytes(
            node.get(362..364)
                .ok_or(ContextSnapshot)?
                .try_into()
                .unwrap(),
        ) as usize;
        if count > 11 {
            return Err(ContextSnapshot);
        }
        let mut slot = 0;
        while slot < count {
            let key = word(node, 8 + slot * 8)?;
            if token == key {
                let value = node.get(96 + slot * 24..).ok_or(ContextSnapshot)?;
                return token_amount(value, limit);
            }
            if token < key {
                break;
            }
            slot += 1;
        }
        if height == 0 {
            return Ok(0);
        }
        ptr = word(node, 368 + slot * 8)?;
        if ptr == 0 {
            return Err(ContextSnapshot);
        }
        height -= 1;
    }
}

// 0x421a520 compares eight 16+4 byte constants before the second lookup.
const EXEMPT: [[u8; 20]; 8] = [
    [
        0x1, 0x4, 0x61, 0xc1, 0x4e, 0x14, 0x6a, 0xc3, 0x5f, 0xe4, 0x22, 0x71, 0xbd, 0xc1, 0x13,
        0x4e, 0xe3, 0x1c, 0x70, 0x3a,
    ],
    [
        0x31, 0xca, 0x83, 0x95, 0xcf, 0x83, 0x7d, 0xe0, 0x8b, 0x24, 0xda, 0x3f, 0x66, 0xe, 0x77,
        0x76, 0x1d, 0xfb, 0x97, 0x4b,
    ],
    [
        0x76, 0x84, 0x84, 0xf7, 0xe2, 0xeb, 0xb6, 0x75, 0xc5, 0x78, 0x38, 0x36, 0x6c, 0x2, 0xae,
        0x99, 0xba, 0x2a, 0x9b, 0x8,
    ],
    [
        0xc6, 0x4c, 0xc0, 0xb, 0x46, 0x10, 0x1b, 0xd4, 0xa, 0xa1, 0xc3, 0x12, 0x11, 0x95, 0xe8,
        0x5c, 0xb, 0x9, 0x18, 0xd8,
    ],
    [
        0x7, 0xbe, 0xd5, 0xc0, 0x83, 0x6, 0xe0, 0x26, 0x79, 0x7e, 0x5e, 0xa9, 0x3c, 0x29, 0x3a,
        0xbc, 0x56, 0x73, 0xc2, 0xad,
    ],
    [
        0x93, 0xe2, 0x55, 0x1d, 0x82, 0x1d, 0xda, 0x10, 0x80, 0xa3, 0x72, 0xf0, 0xb0, 0x4b, 0x86,
        0x46, 0x83, 0x20, 0x33, 0x3d,
    ],
    [
        0xa1, 0x50, 0x99, 0xa3, 0xb, 0xbf, 0x2e, 0x68, 0x94, 0x2d, 0x6f, 0x4c, 0x43, 0xd7, 0xd,
        0x4, 0xfa, 0xea, 0xb0, 0xa0,
    ],
    [
        0xdf, 0xc2, 0x4b, 0x7, 0x7b, 0xc1, 0x42, 0x5a, 0xd1, 0xde, 0xa7, 0x5b, 0xcb, 0x6f, 0x81,
        0x58, 0xe1, 0xd, 0xf3, 0x3,
    ],
];

// Mode four at 0x447c3b0. Only RAX is consumed by 0x2a8872b.
fn zero_token<'a>(
    base: &[u8],
    user: &[u8; 20],
    fallback: (u32, u64),
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<i64, CallerStop> {
    let account = super::account::select(base, user, resolve, fallback.0, fallback.1)?;
    let cap = *base.get(0x509).ok_or(ContextSnapshot)?;
    let available = super::cross::available(
        account,
        base,
        super::cross::Requirement::CappedDivisor(cap),
        resolve,
    )?;
    if EXEMPT.contains(user) {
        return Ok(available);
    }
    let map = base.get(0xa8..).ok_or(ContextSnapshot)?;
    let row = match word(map, 16)? {
        0 => None,
        1 => {
            let ptr = word(map, 8)?;
            let row = resolve(ptr).filter(|_| ptr != 0).ok_or(ContextSnapshot)?;
            (row.get(88..108).ok_or(ContextSnapshot)? == user).then_some(row)
        }
        _ => super::account::probe::<112, 88>(map, user, resolve)?,
    };
    let Some(row) = row else { return Ok(available) };
    let amount = i64::try_from(word(row, 72)?).map_err(|_| TokenLimit)?;
    // CVTSI2SD, MULSD, then truncation with a saturated upper bound.
    Ok(available.saturating_sub((amount as f64 * 1.01) as i64))
}
