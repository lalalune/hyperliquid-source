//! Multi-entry branch of the group account lookup at #115 0x4716c3b.
use super::{context::word, CallerStop};
use CallerStop::{AccountIndex, ContextSnapshot};

// 0x4717440 writes exactly twenty raw bytes into SipHash-1-3.
fn address_hash(left: u64, right: u64, user: &[u8; 20]) -> u64 {
    let mut a = left ^ 0x736f6d6570736575;
    let mut b = right ^ 0x646f72616e646f6d;
    let mut c = left ^ 0x6c7967656e657261;
    let mut d = right ^ 0x7465646279746573;
    let (blocks, tail) = user.as_chunks::<8>();
    let last = (20 << 56) | u64::from(u32::from_le_bytes(tail.try_into().unwrap()));
    for (i, message) in blocks
        .iter()
        .copied()
        .map(u64::from_le_bytes)
        .chain([last, 0, 0, 0])
        .enumerate()
    {
        if i == 3 {
            c ^= 255;
        }
        d ^= message;
        // The last three rounds absorb no message.
        a = a.wrapping_add(b);
        c = c.wrapping_add(d);
        b = b.rotate_left(13) ^ a;
        d = d.rotate_left(16) ^ c;
        a = a.rotate_left(32).wrapping_add(d);
        c = c.wrapping_add(b);
        b = b.rotate_left(17) ^ c;
        d = d.rotate_left(21) ^ a;
        c = c.rotate_left(32);
        a ^= message;
    }
    a ^ b ^ c ^ d
}

pub(super) fn indexed<'a>(
    map: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, CallerStop> {
    probe::<152, 128>(map, user, resolve)
}

// 0x26fe6d0 uses the same control and index layout as 0x3ee6740,
// but a shorter row and a different offset for the twenty-byte key.
pub(super) fn indexed_user<'a>(
    map: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, CallerStop> {
    probe::<96, 72>(map, user, resolve)
}

pub(super) fn probe<'a, const STRIDE: u64, const KEY: usize>(
    map: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<Option<&'a [u8]>, CallerStop> {
    let count = word(map, 16)?;
    let controls = word(map, 24)?;
    let mask = word(map, 32)?;
    if controls == 0 || !mask.wrapping_add(1).is_power_of_two() {
        return Err(AccountIndex);
    }
    let hash = address_hash(word(map, 56)?, word(map, 64)?, user);
    let tag = (hash >> 57) as u8;
    let mut start = hash & mask;
    // 0x3ee6740 reads one contiguous group including any replicated suffix.
    let bytes = resolve(controls).ok_or(ContextSnapshot)?;
    for step in 1..=1 + mask / 16 {
        let lanes = bytes
            .get(start as usize..)
            .and_then(|s| s.first_chunk::<16>())
            .ok_or(ContextSnapshot)?;
        for (lane, &control) in lanes.iter().enumerate() {
            if control != tag {
                continue;
            }
            let bucket = (start + lane as u64) & mask;
            let distance = (bucket + 1).checked_mul(8).ok_or(AccountIndex)?;
            let address = controls.checked_sub(distance).ok_or(AccountIndex)?;
            let index = word(resolve(address).ok_or(ContextSnapshot)?, 0)?;
            if index >= count {
                return Err(AccountIndex);
            }
            let offset = index.checked_mul(STRIDE).ok_or(AccountIndex)?;
            let ptr = word(map, 8)?;
            if ptr == 0 {
                return Err(ContextSnapshot);
            }
            let rows = resolve(ptr).ok_or(ContextSnapshot)?;
            let row = rows.get(offset as usize..).ok_or(ContextSnapshot)?;
            if row.get(KEY..KEY + 20).ok_or(ContextSnapshot)? == user {
                return Ok(Some(row));
            }
        }
        if lanes.contains(&0xff) {
            return Ok(None);
        }
        start = start.wrapping_add(step * 16) & mask;
    }
    // A valid table has an empty lane. Bound malformed snapshots.
    Err(AccountIndex)
}

// Both 0x447c3b0 and 0x2f06639 use the same account index and lazy default.
pub(super) fn select<'a>(
    context: &[u8],
    user: &[u8; 20],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
    account_guard: u32,
    default_account: u64,
) -> Result<&'a [u8], CallerStop> {
    use CallerStop::*;
    let read = |addr| resolve(addr).filter(|_| addr != 0).ok_or(ContextSnapshot);
    let hit = match word(context, 0x70)? {
        0 => None,
        1 => {
            let entry = read(word(context, 0x68)?)?;
            (entry.get(128..148).ok_or(ContextSnapshot)? == user).then_some(entry)
        }
        _ => indexed(&context[96..], user, resolve)?,
    };
    if account_guard != 0 {
        return Err(AccountInitialization);
    }
    match hit {
        Some(a) => Ok(a),
        None => read(default_account),
    }
}
