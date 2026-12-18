//! Physical signer resolution used by history projection at 0x37bf830.
//! Addresses are fixture IDs; invalid fixtures are errors, not native behavior.
use super::Key;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    InvalidRing,
    MissingNode(u64),
    InvalidNode,
    LongSortRequired,
}

/// Decoded descriptor at context+0xd0. Only minimum-i64 selects a tree.
/// Ring keys must increase strictly in logical order; tree nodes must obey
/// B-tree search ordering. Unvisited nodes are not validated.
pub enum SignerMap<'a> {
    Ring {
        rows: &'a [[u8; 112]],
        head: usize,
        length: usize,
    },
    Tree {
        nodes: &'a BTreeMap<u64, &'a [u8]>,
        root: u64,
        height: usize,
    },
}
fn read<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], LookupError> {
    bytes
        .get(offset..offset + N)
        .and_then(|v| v.try_into().ok())
        .ok_or(LookupError::InvalidNode)
}
/// Resolve once. Misses preserve twenty input bytes; mapped keys are not
/// looked up again. A hit reads twenty bytes at native value+0x3c.
pub fn resolve_signer_key(key: Key, map: &SignerMap<'_>) -> Result<Key, LookupError> {
    match map {
        SignerMap::Ring { rows, head, length } => {
            if *length == 0 {
                return Ok(key);
            }
            let capacity = rows.len();
            if *length > capacity || capacity == 0 || *head >= capacity {
                return Err(LookupError::InvalidRing);
            }
            // The caller adds the original head to the returned logical index
            // and subtracts capacity only once. Admit canonical ring heads.
            let head = *head;
            // Native 0x4554cb0 searches one of two physical spans. Strict
            // ordering makes logical-index binary search return the same hit.
            let mut low = 0;
            let mut high = *length;
            while low < high {
                let mid = low + (high - low) / 2;
                let slot = if mid >= capacity - head {
                    mid - (capacity - head)
                } else {
                    head + mid
                };
                let row = &rows[slot];
                match row[..20].cmp(&key) {
                    std::cmp::Ordering::Less => low = mid + 1,
                    std::cmp::Ordering::Greater => high = mid,
                    std::cmp::Ordering::Equal => return Ok(row[0x54..0x68].try_into().unwrap()),
                }
            }
            Ok(key)
        }
        SignerMap::Tree {
            nodes,
            root,
            height,
        } => {
            if *root == 0 {
                return Ok(key);
            }
            let mut address = *root;
            let mut depth = *height;
            let mut seen = BTreeSet::new();
            loop {
                if address == 0 || !seen.insert(address) {
                    return Err(LookupError::InvalidNode);
                }
                let bytes = nodes
                    .get(&address)
                    .ok_or(LookupError::MissingNode(address))?;
                let count = u16::from_le_bytes(read(bytes, 0x4ae)?) as usize;
                if count > 11 {
                    return Err(LookupError::InvalidNode);
                }
                let mut edge = count;
                for slot in 0..count {
                    let stored: Key = read(bytes, 0x3d0 + 20 * slot)?;
                    match key.cmp(&stored) {
                        std::cmp::Ordering::Equal => return read(bytes, 0x44 + 0x58 * slot),
                        std::cmp::Ordering::Less => {
                            edge = slot;
                            break;
                        }
                        std::cmp::Ordering::Greater => {}
                    }
                }
                if depth == 0 {
                    return Ok(key);
                }
                address = u64::from_le_bytes(read(bytes, 0x4b0 + 8 * edge)?);
                depth -= 1;
            }
        }
    }
}
/// Logical set from the short (at most twenty inputs) branch of 0x451f060.
/// Resolve before sorting and coalescing: remapping can reorder and collide.
/// Source keys are already projected from their separate key-only tree.
/// There is no filtering by the independently produced weights.
pub fn short_history_signers(keys: &[Key], map: &SignerMap<'_>) -> Result<Vec<Key>, LookupError> {
    if keys.len() > 20 {
        return Err(LookupError::LongSortRequired);
    }
    let mut result = keys
        .iter()
        .map(|key| resolve_signer_key(*key, map))
        .collect::<Result<Vec<_>, _>>()?;
    result.sort_unstable();
    result.dedup();
    Ok(result)
}

/// Logical member projection for every input length in producer 0x451f060.
/// Unlike `short_history_signers`, this includes the >=21-input sort branch.
/// This recovers the sorted unique keys, not the native tree descriptor,
/// allocator, panic ABI, or scratch allocation policy. Fixture premises and
/// validation errors are those of `resolve_signer_key`.
pub fn history_signers(keys: &[Key], map: &SignerMap<'_>) -> Result<Vec<Key>, LookupError> {
    let mut result = keys
        .iter()
        .map(|key| resolve_signer_key(*key, map))
        .collect::<Result<Vec<_>, _>>()?;
    // Both target paths use unsigned lexicographic twenty-byte comparisons.
    // Stable sorting follows the long branch; equal keys carry no payload.
    result.sort();
    result.dedup();
    Ok(result)
}
