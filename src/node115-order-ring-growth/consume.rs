//! The ring part of 0x518e690, up to the call at 0x518e9c8.
use super::Error;
use super::Row;
use super::append::AppendError;

/// Numeric projection of the three little-endian words. All bit patterns
/// are defined here, without attributing validity to any packed date.
pub fn projected_value(words: [u8; 12]) -> u64 {
    let packed = i32::from_le_bytes(words[..4].try_into().unwrap());
    let second = u32::from_le_bytes(words[4..8].try_into().unwrap());
    let third = u32::from_le_bytes(words[8..].try_into().unwrap());
    let prior = i64::from(packed >> 13) - 1;
    let ordinal = i64::from((packed >> 4) & 511);
    // The native negative-year correction adds whole 400-year cycles.
    let days =
        365 * prior + prior.div_euclid(4) - prior.div_euclid(100) + prior.div_euclid(400) + ordinal
            - 719163;
    let value = (days * 86400 + i64::from(second)) * 1000 + i64::from(third / 1_000_000);
    value.max(0) as u64
}

/// Consume at most one row. The returned key must be processed by the
/// caller before deciding whether to repeat. The backing is never cleared.
pub fn pop_ready(
    rows: &[Row],
    head: &mut usize,
    length: &mut usize,
    limit: u64,
    offset: u64,
) -> Result<Option<[u8; 12]>, AppendError> {
    if *length > rows.len() {
        return Err(AppendError::InvalidLength);
    }
    if *length == 0 {
        return Ok(None);
    }
    let row = rows
        .get(*head)
        .ok_or(AppendError::Storage(Error::InvalidHead))?;
    let value = projected_value(row[16..28].try_into().unwrap());
    if limit < value.saturating_add(offset) {
        return Ok(None);
    }
    *head = if *head + 1 == rows.len() {
        0
    } else {
        *head + 1
    };
    *length -= 1;
    Ok(Some(row[..12].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::append::{Entry, append};
    use alloc::vec;

    #[test]
    fn appended_key_survives_growth_and_wrap() {
        let mut rows = vec![[0; 32]; 2];
        let (mut head, mut length) = (1, 0);
        for id in 1u64..=3 {
            let mut level_argument = [0; 12];
            level_argument[..4].copy_from_slice(&((1970u32 << 13) | 16).to_le_bytes());
            level_argument[4] = id as u8;
            let entry = Entry {
                saved_f0: id,
                saved_dc: 77,
                copy_prefix: [9; 4],
                level_argument,
            };
            append(&mut rows, &mut head, &mut length, entry).unwrap();
        }
        for id in 1u64..=3 {
            let mut pop = |limit| pop_ready(&rows, &mut head, &mut length, limit, 1).unwrap();
            assert_eq!(pop(id * 1000), None);
            let key = pop(id * 1000 + 1).unwrap();
            assert_eq!(key[..8], id.to_le_bytes());
            assert_eq!(key[8..], 77u32.to_le_bytes());
        }
        assert_eq!(length, 0);
    }

    #[test]
    fn invalid_nonempty_descriptor_preserved() {
        for (mut h, mut n) in [(2, 1), (0, 3)] {
            let before = (h, n);
            assert!(pop_ready(&[[0; 32]; 2], &mut h, &mut n, 0, 0).is_err());
            assert_eq!((h, n), before);
        }
    }
}
