//! Physical inputs to the #115 local and paired first-level readers.
use crate::spot_books::Book;

#[derive(Debug, PartialEq, Eq)]
pub enum LevelError {
    InvalidRing,
    InvalidTree,
    MissingBytes(u64),
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn first<'a>(side: &[u8], resolve: &impl Fn(u64) -> Option<&'a [u8]>) -> Result<i64, LevelError> {
    use LevelError::*;
    let capacity = word(side, 0);
    let mut address = word(side, 8);
    let position = word(side, 16);
    let count = word(side, 24);
    if count == 0 {
        return Ok(0);
    }
    let read = |at, end| {
        resolve(at)
            .filter(|b| b.len() >= end)
            .ok_or(MissingBytes(at))
    };
    if capacity == 1 << 63 {
        if address == 0 {
            return Err(InvalidTree);
        }
        // Each descent consumes a different node in a coherent tree.
        if position >= count {
            return Err(InvalidTree);
        }
        for _ in 0..position {
            let node = read(address, 0x5f0)?;
            address = word(node, 0x5e8);
            if address == 0 {
                return Err(InvalidTree);
            }
        }
        let leaf = read(address, 0x5e4)?;
        if !(1..=11).contains(&u16::from_le_bytes([leaf[0x5e2], leaf[0x5e3]])) {
            return Err(InvalidTree);
        }
        Ok(word(leaf, 0x588) as i64)
    } else {
        let head = position.checked_sub(capacity).unwrap_or(position);
        if count > capacity || head >= capacity || capacity > (isize::MAX as u64) / 136 {
            return Err(InvalidRing);
        }
        let offset = head as usize * 136;
        Ok(word(read(address, offset + 8)?, offset) as i64)
    }
}

impl Book {
    /// Resolve allocation bases for deques and nodes in coherent snapshots.
    /// Only the first key is required, including when that key is zero.
    pub fn from_record<'a>(
        record: &[u8; 288],
        resolve: impl Fn(u64) -> Option<&'a [u8]>,
    ) -> Result<Self, LevelError> {
        Ok(Self {
            keys: [
                first(&record[168..], &resolve)?,
                first(&record[200..], &resolve)?,
            ],
            stored: word(record, 264),
        })
    }
}
