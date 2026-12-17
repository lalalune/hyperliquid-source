//! Entry positions in sorted #115 referral deques. Inputs must be sorted
//! and unique in logical order. Only probed keys are inspected.
use crate::{
    volume::{
        word, Allocations,
        SnapshotError::{self, *},
    },
    Address,
};
use core::cmp::Ordering;

#[derive(Debug, Eq, PartialEq)]
pub enum Entry {
    Occupied(usize),
    Vacant(usize),
}

/// Search the address index at registration state +0xf8.
pub fn referrer(
    header: &[u8],
    memory: &Allocations<'_>,
    user: &Address,
) -> Result<Entry, SnapshotError> {
    search(header, memory, 104, |row| Ok(row[..20].cmp(user)))
}

fn search(
    header: &[u8],
    memory: &Allocations<'_>,
    stride: usize,
    compare: impl Fn(&[u8]) -> Result<Ordering, SnapshotError>,
) -> Result<Entry, SnapshotError> {
    let capacity = word(header, 0)?;
    if capacity == 1 << 63 {
        return Err(InvalidLayout);
    }
    let count = word(header, 24)?;
    if count == 0 {
        return Ok(Entry::Vacant(0));
    }
    let head = word(header, 16)?;
    if head >= capacity || count > capacity {
        return Err(InvalidLayout);
    }
    let bytes = memory.get(&word(header, 8)?).ok_or(MissingAllocation)?;
    let size = (capacity as usize)
        .checked_mul(stride)
        .ok_or(InvalidLayout)?;
    let slots = bytes.get(..size).ok_or(Truncated)?;
    let (mut low, mut high) = (0, count as usize);
    while low < high {
        let mid = low + (high - low) / 2;
        let start = (head as usize + mid) % capacity as usize * stride;
        match compare(&slots[start..start + stride])? {
            Ordering::Equal => return Ok(Entry::Occupied(mid)),
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
        }
    }
    Ok(Entry::Vacant(low))
}
