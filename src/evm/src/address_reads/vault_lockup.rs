//! Node #115 vault time callback (0x44acdc0). Pointer targets are borrowed
//! from an offline snapshot. Native timestamps must be valid packed dates.
use super::{
    vault_clock::advance_clock,
    vault_duration::vault_duration,
    vault_rows::VaultPayload,
    vault_user_index::{vault_user_index, VaultUserEntry},
};
use std::collections::{BTreeMap, VecDeque};

/// Supply the storage corresponding to the payload's user collection at +80.
pub enum Users<'a> {
    Deque(&'a VecDeque<VaultUserEntry>),
    Tree(&'a BTreeMap<u64, &'a [u8]>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    WrongStorage,
    InvalidNode(u64),
}

fn word(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

impl<'a> Users<'a> {
    pub(super) fn find(
        &self,
        payload: &VaultPayload,
        key: &[u8; 20],
    ) -> Result<Option<&'a [u8]>, SnapshotError> {
        let tree = word(payload, 80) == 1 << 63;
        let nodes = match *self {
            Self::Deque(rows) if !tree => {
                return Ok(vault_user_index(rows, key)
                    .ok()
                    .and_then(|i| rows.get(i))
                    .map(|r| &r[24..]))
            }
            Self::Tree(nodes) if tree => nodes,
            _ => return Err(SnapshotError::WrongStorage),
        };
        let mut id = word(payload, 88);
        if id == 0 {
            return Ok(None);
        }
        let mut height = word(payload, 96);
        for _ in 0..nodes.len() {
            let err = SnapshotError::InvalidNode(id);
            let node = *nodes.get(&id).ok_or(err)?;
            if id == 0 || node.len() < 0x2f8 {
                return Err(SnapshotError::InvalidNode(id));
            }
            let count = u16::from_le_bytes([node[0x2f6], node[0x2f7]]) as usize;
            if count > 11 {
                return Err(SnapshotError::InvalidNode(id));
            }
            let mut slot = 0;
            for candidate in node[0x218..].chunks_exact(20).take(count) {
                match key.as_slice().cmp(candidate) {
                    std::cmp::Ordering::Equal => {
                        return Ok(Some(&node[48 * slot..48 * (slot + 1)]))
                    }
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => slot += 1,
                }
            }
            if height == 0 {
                return Ok(None);
            }
            if node.len() < 0x300 + 8 * slot {
                return Err(SnapshotError::InvalidNode(id));
            }
            id = word(node, 0x2f8 + 8 * slot);
            height -= 1;
        }
        Err(SnapshotError::InvalidNode(id))
    }
}

// Days preceding the year within its Gregorian cycle determine both
// weekday and the common-year flag at 0x46be3b.
fn flags(year: i32) -> i32 {
    let y = year.rem_euclid(400);
    let prior = 365 * y + (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400;
    let common = y % 4 != 0 || (y % 100 == 0 && y != 0);
    (prior + 3) % 7 + 1 + 8 * i32::from(common)
}

fn advance_date(date: i32, days: i32) -> Option<i32> {
    let mut year = date >> 13;
    let mut bits = date & 15;
    let mut ordinal = ((date >> 4) & 511) + days;
    // Nonnegative displacement capped at 106752 days by advance_clock.
    loop {
        let length = 366 - (bits >> 3);
        if ordinal <= length {
            return Some((year << 13) | (ordinal << 4) | bits);
        }
        ordinal -= length;
        year += 1;
        if year > 262142 {
            return None;
        }
        bits = flags(year);
    }
}

/// Time callback for execute_vault_precompile. Snapshot errors are local
/// diagnostics. A native user miss yields the epoch, including on a null root.
pub fn lockup_until(
    payload: &VaultPayload,
    users: &Users<'_>,
    key: &[u8; 20],
) -> Result<(i32, u32, u32), SnapshotError> {
    let Some(value) = users.find(payload, key)? else {
        return Ok((0xf6401a, 0, 0));
    };
    let date = i32::from_le_bytes(value[36..40].try_into().unwrap());
    let clock = word(value, 40);
    let duration = vault_duration(f64::from_bits(word(payload, 120)));
    let ([sec, ns], carry) = advance_clock(&[clock as u32, (clock >> 32) as u32], duration);
    Ok(match advance_date(date, (carry / 86400) as i32) {
        Some(day) => (day, sec, ns),
        None => (0x7fffd6de, 86399, 999_999_999),
    })
}
