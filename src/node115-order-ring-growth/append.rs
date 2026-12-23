//! Post-tracker append in both #115 insert owners. The first four bytes
//! come from the copy after the shared call, not necessarily the input order.
use super::{Error, Row, grow_full};
use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    InvalidLength,
    Storage(Error),
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub saved_f0: u64,
    pub saved_dc: u32,
    pub copy_prefix: [u8; 4],
    pub level_argument: [u8; 12],
}

/// Backing length denotes physical slots. Return the written slot.
/// Malformed descriptors are rejected locally before mutation.
pub fn append(
    backing: &mut Vec<Row>,
    head: &mut usize,
    length: &mut usize,
    entry: Entry,
) -> Result<usize, AppendError> {
    if *length > backing.len() {
        return Err(AppendError::InvalidLength);
    }
    if *length == backing.len() {
        grow_full(backing, head).map_err(AppendError::Storage)?;
    } else if *head >= backing.len() {
        return Err(AppendError::Storage(Error::InvalidHead));
    }
    let until_wrap = backing.len() - *head;
    let slot = if *length >= until_wrap {
        *length - until_wrap
    } else {
        *head + *length
    };
    *length += 1;
    let row = &mut backing[slot];
    row[..8].copy_from_slice(&entry.saved_f0.to_le_bytes());
    row[8..12].copy_from_slice(&entry.saved_dc.to_le_bytes());
    row[12..16].copy_from_slice(&entry.copy_prefix);
    row[16..28].copy_from_slice(&entry.level_argument);
    Ok(slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn reject_before_mutation() {
        let entry = Entry {
            saved_f0: 1,
            saved_dc: 2,
            copy_prefix: [3; 4],
            level_argument: [4; 12],
        };
        for (cap, mut head, mut len) in [(0, 1, 0), (3, 3, 2), (3, 3, 3), (3, 0, 4)] {
            let mut rows = vec![[55; 32]; cap];
            let before = (rows.clone(), head, len);
            assert!(append(&mut rows, &mut head, &mut len, entry).is_err());
            assert_eq!((rows, head, len), before);
        }
    }
}
