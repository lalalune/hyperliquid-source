//! Read the registration gate from a relocated snapshot of a looked-up user.
//! Each key is a native allocation base. No address is dereferenced.
mod tree;
use alloc::collections::BTreeMap;

pub type Allocations<'a> = BTreeMap<u64, &'a [u8]>;

/// A snapshot error is separate from an action rejection.
#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Truncated,
    MissingAllocation,
    InvalidLayout,
}

use SnapshotError::*;

pub(crate) fn word(bytes: &[u8], offset: usize) -> Result<u64, SnapshotError> {
    let data = bytes.get(offset..offset + 8).ok_or(Truncated)?;
    Ok(u64::from_le_bytes(data.try_into().unwrap()))
}

/// Sum only live rows, starting at the user value returned by 0x4716f00.
/// The remaining five words of each reward value do not participate.
pub fn total(user: &[u8], memory: &Allocations<'_>) -> Result<u64, SnapshotError> {
    let capacity = word(user, 0xa0)?;
    if capacity == 1 << 63 {
        return tree::total(user, memory);
    }
    let len = word(user, 0xb8)?;
    if len == 0 {
        return Ok(0);
    }
    let head = word(user, 0xb0)?;
    if head >= capacity || len > capacity {
        return Err(InvalidLayout);
    }
    let bytes = memory.get(&word(user, 0xa8)?).ok_or(MissingAllocation)?;
    let extent = (capacity as usize).checked_mul(56).ok_or(InvalidLayout)?;
    let slots = bytes.get(..extent).ok_or(Truncated)?;
    let (prefix, suffix) = slots.split_at(head as usize * 56);
    suffix
        .chunks_exact(56)
        .chain(prefix.chunks_exact(56))
        .take(len as usize)
        .try_fold(0u64, |sum, slot| Ok(sum.saturating_add(word(slot, 8)?)))
}
