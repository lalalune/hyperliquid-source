// SPDX-License-Identifier: MIT
//! Byte-view recovery of #115 compact unregister removal helpers.
//! Native storage ownership stays with the caller. Rows are opaque snapshots:
//! copied pointer bytes are never dereferenced or destroyed by this module.
//! Bounds is host policy, not the behavior of corrupt native pointers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidView {
    Bounds,
}

/// Remove a validator row (0x4562050..0x4562184).
/// Header words are capacity, uninterpreted allocation address, head, length.
/// A miss writes only the output's eight-byte capacity niche at +24.
pub fn remove_validator(
    header: &mut [u64; 4],
    rows: &mut [[u8; 112]],
    index: u64,
    output: &mut [u8; 112],
) -> Result<bool, InvalidView> {
    remove(header, rows, index, output, 24, &(1u64 << 63).to_le_bytes())
}

/// Remove a timestamp row (0x4562190..0x456226a).
/// A miss writes only output byte +44 = 2; all other bytes are preserved.
pub fn remove_timestamp(
    header: &mut [u64; 4],
    rows: &mut [[u8; 48]],
    index: u64,
    output: &mut [u8; 48],
) -> Result<bool, InvalidView> {
    remove(header, rows, index, output, 44, &[2])
}

fn remove<const N: usize>(
    header: &mut [u64; 4],
    rows: &mut [[u8; N]],
    index: u64,
    output: &mut [u8; N],
    niche: usize,
    none: &[u8],
) -> Result<bool, InvalidView> {
    // The target reads only length before rejecting an out-of-range index.
    if index >= header[3] {
        output[niche..niche + none.len()].copy_from_slice(none);
        return Ok(false);
    }
    let bounds = InvalidView::Bounds;
    let capacity = usize::try_from(header[0]).map_err(|_| bounds)?;
    let head = usize::try_from(header[2]).map_err(|_| bounds)?;
    let live = usize::try_from(header[3]).map_err(|_| bounds)?;
    let index = usize::try_from(index).map_err(|_| bounds)?;
    if live > capacity || head >= capacity || capacity > rows.len() {
        return Err(bounds);
    }
    // Canonical head < capacity is required. No native head normalization is
    // added: the target subtracts capacity only once after head + index.
    let slot = |i: usize| {
        let tail = capacity - head;
        if i < tail {
            head + i
        } else {
            i - tail
        }
    };
    let removed = rows[slot(index)];
    let suffix = live - index - 1;
    if suffix >= index {
        // Prefix wins ties. Shift backward in logical order to avoid overlap.
        for i in (0..index).rev() {
            rows[slot(i + 1)] = rows[slot(i)];
        }
        header[2] = if head + 1 == capacity { 0 } else { head + 1 } as u64;
    } else {
        for i in index..live - 1 {
            rows[slot(i)] = rows[slot(i + 1)];
        }
    }
    header[3] -= 1;
    *output = removed;
    Ok(true)
}
