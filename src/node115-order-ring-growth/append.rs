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

/// Kind-one continuation after the shared insert returns in RAX.
/// The map receives the same key as the ring, even on replacement.
/// Local descriptor errors precede mutation. A later growth failure leaves
/// the map updated, following the native call order on the successful path.
pub fn track_and_append(
    levels: &mut crate::prune::Levels,
    backing: &mut Vec<Row>,
    head: &mut usize,
    length: &mut usize,
    entry: Entry,
    result: u64,
) -> Result<u64, AppendError> {
    if *length > backing.len() {
        return Err(AppendError::InvalidLength);
    }
    if *head >= backing.len().max(1) {
        return Err(AppendError::Storage(Error::InvalidHead));
    }
    levels.insert(crate::flat::Key(entry.saved_f0, entry.saved_dc), result);
    append(backing, head, length, entry)?;
    Ok(result)
}

#[test]
fn repeated_key_still_appends_and_expires() {
    use crate::{
        consume::Threshold,
        flat::{Key, Map},
        prune::Levels,
    };
    let mut levels = Levels::Flat(Map::new());
    let (mut rows, mut head, mut length) = (Vec::new(), 0, 0);
    let e = Entry {
        saved_f0: 42,
        saved_dc: 7,
        copy_prefix: [1; 4],
        level_argument: [0; 12],
    };
    for value in [1, 0, 99, u64::MAX, 2] {
        assert_eq!(
            track_and_append(&mut levels, &mut rows, &mut head, &mut length, e, value),
            Ok(value)
        );
    }
    assert_eq!(length, 5);
    assert!(track_and_append(&mut levels, &mut rows, &mut 9, &mut length, e, 3).is_err());
    assert!(matches!(&levels, Levels::Flat(m) if m == &[(Key(42,7),2)]));
    levels
        .drain(
            &rows,
            &mut head,
            &mut length,
            Threshold {
                limit: 0,
                offset: 0,
            },
        )
        .unwrap();
    assert_eq!(length, 0);
    assert!(matches!(levels, Levels::Flat(m) if m.is_empty()));
}
