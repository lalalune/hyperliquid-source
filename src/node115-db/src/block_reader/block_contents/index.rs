//! Bytewise lookup in a decoded, single-level binary SST index for node #115.
use super::super::index_policy::{IndexKind, IndexPolicy};
use super::super::index_value::IndexEntry;
use node115_block_handle_codec::{BlockHandle, decode_varint64};
use std::cmp::{Ordering, Reverse};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexLookupError {
    UnsupportedKind(IndexKind),
    InvalidSequence,
    Malformed,
    InvalidOrder,
    InvalidHandle,
    Allocation,
}
use IndexLookupError::*;

pub(super) fn length(input: &mut &[u8]) -> Result<usize, IndexLookupError> {
    let (n, used) = decode_varint64(input, 0)
        .filter(|&(n, used)| used <= 5 && n <= u32::MAX.into())
        .ok_or(Malformed)?;
    *input = &input[used..];
    Ok(n as usize)
}

type SortKey<'a> = (&'a [u8], Reverse<u64>);

fn internal(key: &[u8]) -> Result<SortKey<'_>, IndexLookupError> {
    let (user, tag) = key.split_last_chunk::<8>().ok_or(Malformed)?;
    Ok((user, Reverse(u64::from_le_bytes(*tag))))
}

// Compare just the unshared user bytes before overwriting the previous key.
// Prefix compression may extend into a packed sequence/type trailer.
pub(super) fn advance<'a>(
    key: &'a mut Vec<u8>,
    shared: usize,
    suffix: &[u8],
    includes_sequence: bool,
    initial: bool,
    first: Option<SortKey<'_>>,
) -> Result<SortKey<'a>, IndexLookupError> {
    if shared > key.len() {
        return Err(Malformed);
    }
    let mut order = Ordering::Less;
    let mut old_tag = Reverse(0);
    if !initial {
        let old = if includes_sequence {
            internal(key)?
        } else {
            (key.as_slice(), Reverse(0))
        };
        if first.is_some_and(|k| old >= k) {
            return Err(InvalidOrder);
        }
        old_tag = old.1;
        let size = shared
            .checked_add(suffix.len())
            .and_then(|n| n.checked_sub(if includes_sequence { 8 } else { 0 }))
            .ok_or(Malformed)?;
        order = if shared < size.min(old.0.len()) {
            old.0[shared..].cmp(&suffix[..size - shared])
        } else {
            old.0.len().cmp(&size)
        };
    }
    key.truncate(shared);
    key.try_reserve(suffix.len()).map_err(|_| Allocation)?;
    key.extend_from_slice(suffix);
    let now = if includes_sequence {
        internal(key)?
    } else {
        (key.as_slice(), Reverse(0))
    };
    if !order.then(old_tag.cmp(&now.1)).is_lt() || first.is_some_and(|k| k > now) {
        return Err(InvalidOrder);
    }
    Ok(now)
}

/// Select the first data handle considered by a filtered, bytewise Get. A
/// candidate may still miss in the data block. Use decoded index bytes and the
/// policy from this table's properties. No timestamp or global-sequence rewrite
/// is applied. Set data_end to an exclusive upper bound on stored data blocks
/// including their five-byte trailers, normally the index offset.
///
/// Scan the whole index, checking order, restart boundaries and handle ranges
/// even after locating a candidate. Scratch space scales with one separator.
pub fn select_index_handle(
    index: &[u8],
    policy: IndexPolicy,
    user_key: &[u8],
    snapshot: u64,
    data_end: u64,
) -> Result<Option<BlockHandle>, IndexLookupError> {
    let mut selected = None;
    visit_index_handles(index, policy, user_key, snapshot, data_end, |handle| {
        selected = Some(handle);
        false
    })?;
    Ok(selected)
}

/// Visit candidates in Get order. Return true only after exhausting a block.
/// A first-key gap or false return stops further visits. Later index errors
/// still invalidate the result, so only commit the lookup after success.
pub(super) fn visit_index_handles(
    index: &[u8],
    policy: IndexPolicy,
    user_key: &[u8],
    snapshot: u64,
    data_end: u64,
    mut visit: impl FnMut(BlockHandle) -> bool,
) -> Result<(), IndexLookupError> {
    if !matches!(
        policy.kind,
        IndexKind::Binary | IndexKind::BinaryWithFirstKey
    ) {
        return Err(UnsupportedKind(policy.kind));
    }
    if snapshot > u64::MAX >> 8 {
        return Err(InvalidSequence);
    }
    // #115 LookupKey uses kValueTypeForSeek (0x16).
    let target = (
        user_key,
        Reverse(if policy.includes_sequence {
            (snapshot << 8) | 0x16
        } else {
            0
        }),
    );
    let (content, count) = index.split_last_chunk::<4>().ok_or(Malformed)?;
    let count = u32::from_le_bytes(*count);
    if count == 0 || count & 0x8000_0000 != 0 {
        return Err(Malformed);
    }
    let n = (count as usize).checked_mul(4).ok_or(Malformed)?;
    let (entries, offsets) = content.split_at(content.len().checked_sub(n).ok_or(Malformed)?);
    let mut restarts = offsets
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        .peekable();
    if restarts.peek() != Some(&0) {
        return Err(Malformed);
    }
    if entries.is_empty() {
        return if count == 1 { Ok(()) } else { Err(Malformed) };
    }

    let mut remaining = entries;
    let mut key = Vec::new();
    let mut previous = BlockHandle::default();
    let mut end = 0;
    let mut visiting = true;
    while !remaining.is_empty() {
        let pos = entries.len() - remaining.len();
        let shared = length(&mut remaining)?;
        let unshared = length(&mut remaining)?;
        if restarts.peek() == Some(&pos) {
            if shared != 0 {
                return Err(Malformed);
            }
            restarts.next();
        }
        let value_len = policy
            .full_values
            .then(|| length(&mut remaining))
            .transpose()?;
        let (suffix, values) = remaining.split_at_checked(unshared).ok_or(Malformed)?;
        // #115 0x6168220 takes a previous handle only for a shared prefix.
        // An unshared key between two restart points also uses an absolute pair.
        let base = policy.delta_base(shared == 0, previous);
        let (value, tail) = values
            .split_at_checked(value_len.unwrap_or(values.len()))
            .ok_or(Malformed)?;
        let (entry, rest) =
            IndexEntry::read(value, base, policy.has_first_key()).map_err(|_| Malformed)?;
        remaining = if policy.full_values {
            if !rest.is_empty() {
                return Err(Malformed);
            }
            tail
        } else {
            rest
        };
        if restarts
            .peek()
            .is_some_and(|&next| next < entries.len() - remaining.len())
        {
            return Err(Malformed);
        }

        let h = entry.handle;
        if let Some(b) = base {
            // The primitive deliberately wraps like native DecodeFrom. Reject
            // deltas that cannot describe a mathematical length in this file.
            let delta = h.size.wrapping_sub(b.size) as i64;
            if b.size.checked_add_signed(delta) != Some(h.size) {
                return Err(InvalidHandle);
            }
        }
        if h.size == 0 || h.offset < end {
            return Err(InvalidHandle);
        }
        end = h
            .offset
            .checked_add(h.size)
            .and_then(|n| n.checked_add(5))
            .filter(|&n| n <= data_end)
            .ok_or(InvalidHandle)?;
        previous = h;

        let first = entry
            .first_internal_key
            .map(internal)
            .transpose()?
            .map(|(user, tag)| {
                (
                    user,
                    if policy.includes_sequence {
                        tag
                    } else {
                        Reverse(0)
                    },
                )
            });
        let separator = advance(
            &mut key,
            shared,
            suffix,
            policy.includes_sequence,
            pos == 0,
            first,
        )?;
        if visiting && separator >= target {
            // #115 Get repeats this guard on every successor at 0x610a667.
            visiting = first.is_none_or(|(user, _)| user <= user_key) && visit(h);
        }
    }
    if restarts.next().is_some() {
        return Err(Malformed);
    }
    Ok(())
}
