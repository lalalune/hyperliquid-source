#![no_std]
#![forbid(unsafe_code)]

//! Raw four-word relation for node #115's two-span projection leaf.
//!
//! The original source type, owner, and caller domain remain unresolved.

/// Returns the four output words observed for the raw `(C, B, H, N)` inputs.
///
/// The values are `u64` words with modulo-2^64 arithmetic. This is a safe
/// value-level relation, not the captured function's output-pointer ABI.
pub fn project(c: u64, b: u64, h: u64, n: u64) -> [u64; 4] {
    if n == 0 {
        return [b; 4];
    }

    let a = if h >= c { h.wrapping_sub(c) } else { h };
    let remaining = c.wrapping_sub(a);
    let first_start = b.wrapping_add(a.wrapping_mul(80));

    if n > remaining {
        [
            first_start,
            b.wrapping_add(c.wrapping_mul(80)),
            b,
            b.wrapping_add(n.wrapping_sub(remaining).wrapping_mul(80)),
        ]
    } else {
        [
            first_start,
            b.wrapping_add(a.wrapping_add(n).wrapping_mul(80)),
            b,
            b,
        ]
    }
}

/// Observed arithmetic exits, plus domain checks specific to this safe adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidRange,
    UnknownTag,
    InitialBorrow,
    ByteBorrow,
    FoldCarry,
    FinalCarry,
}

fn contribution(record: &[u8; 80]) -> Result<u64, ProjectionError> {
    let word = |offset: usize| u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap());
    Ok(match word(0) {
        0 => word(24),
        1 => word(24).min(word(40)),
        2 => {
            let delta = record[59]
                .checked_sub(record[58])
                .ok_or(ProjectionError::ByteBorrow)?;
            word(24)
                .saturating_add(u64::from(delta))
                .saturating_add(word(72))
        }
        3 => word(16),
        _ => return Err(ProjectionError::UnknownTag),
    })
}

/// Models the two observed callers' checked difference, zero-seeded fold
/// over projected records, and checked final addition. Names are positional.
/// Only normalized heads (or zero for empty storage) and at most one full
/// traversal are accepted. Arithmetic errors identify branches, not panic ABI.
pub fn projected_total(
    lhs: u64,
    rhs: u64,
    storage: &[[u8; 80]],
    head: usize,
    count: usize,
) -> Result<u64, ProjectionError> {
    use ProjectionError::*;
    let difference = lhs.checked_sub(rhs).ok_or(InitialBorrow)?;
    if head >= storage.len().max(1) || count > storage.len() {
        return Err(InvalidRange);
    }
    let [start, end, _, tail] = project(storage.len() as u64, 0, head as u64, count as u64);
    let first = &storage[(start / 80) as usize..(end / 80) as usize];
    let second = &storage[..(tail / 80) as usize];
    let mut sum = 0u64;
    for record in first.iter().chain(second) {
        sum = sum.checked_add(contribution(record)?).ok_or(FoldCarry)?;
    }
    difference.checked_add(sum).ok_or(FinalCarry)
}
