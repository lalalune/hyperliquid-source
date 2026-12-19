//! Read the native tree history used by #115's unregister follow-up.
//! Addresses are opaque snapshot identifiers resolved by the caller; no native
//! pointers are dereferenced. This module is usable by path while lib.rs remains
//! pinned by earlier evidence.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidHistory {
    NotTree,
    Bounds,
}

fn word(bytes: &[u8], offset: usize) -> Result<u64, InvalidHistory> {
    let raw = bytes
        .get(offset..offset + 8)
        .ok_or(InvalidHistory::Bounds)?;
    Ok(u64::from_le_bytes(raw.try_into().unwrap()))
}

/// Select the last history key from the 32-byte descriptor at state +0x48.
/// Native tree nodes carry a u16 length at +0x37a, keys beginning at +8,
/// and child addresses beginning at +0x380. Only the rightmost path is read.
/// Null roots and empty leaves yield zero, independently of descriptor length.
///
/// The resolver must provide a stable snapshot. Bounds failures are adapter
/// errors, not claims about native malformed-memory behavior. Nonempty trees
/// must have consistent height and links; ordering is not revalidated.
pub fn last_key<'a>(
    header: &[u8; 32],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Result<u64, InvalidHistory> {
    if word(header, 0)? != 1 << 63 {
        return Err(InvalidHistory::NotTree);
    }
    let mut address = word(header, 8)?;
    if address == 0 {
        return Ok(0);
    }
    let mut height = word(header, 16)?;
    if height > 64 {
        return Err(InvalidHistory::Bounds);
    }
    loop {
        let node =
            if address == 0 { None } else { resolve(address) }.ok_or(InvalidHistory::Bounds)?;
        let count = u16::from_le_bytes(
            node.get(0x37a..0x37c)
                .ok_or(InvalidHistory::Bounds)?
                .try_into()
                .unwrap(),
        ) as usize;
        if count > 11 {
            return Err(InvalidHistory::Bounds);
        }
        if height == 0 {
            return if count == 0 {
                Ok(0)
            } else {
                word(node, count * 8)
            };
        }
        address = word(node, 0x380 + count * 8)?;
        height -= 1;
    }
}
