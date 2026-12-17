//! Physical map inputs to the execution-row comparator at node #115 0x2e35350.
//! Fixture addresses are identifiers, never dereferenced process pointers.
use super::{decode_entry, Entry};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq)]
pub enum MapProjectionError {
    InvalidRing,
    MissingNode(u64),
    InvalidNode,
    CountMismatch,
}

/// Project the flat arm's 32-byte rows in forward ring order. `rows.len()` is
/// capacity. For nonempty inputs the native head admits a single subtraction.
/// Empty inputs ignore head. Invalid descriptors return safe-API errors, not
/// a model of native invalid-pointer behavior. No sorting or deduplication.
pub fn map_ring_entries(
    rows: &[[u8; 32]],
    head: usize,
    length: usize,
) -> Result<Vec<Entry>, MapProjectionError> {
    let capacity = rows.len();
    if length > capacity {
        return Err(MapProjectionError::InvalidRing);
    }
    if length == 0 {
        return Ok(Vec::new());
    }
    let start = if head >= capacity {
        head - capacity
    } else {
        head
    };
    if start >= capacity {
        return Err(MapProjectionError::InvalidRing);
    }
    let first = length.min(capacity - start);
    Ok(rows[start..start + first]
        .iter()
        .chain(rows[..length - first].iter())
        .map(decode_entry)
        .collect())
}

/// Project the tree arm in native in-order visitation order. Values are u64
/// lanes at node+8; twenty-byte keys start at node+0x60. Valid trees have at most
/// eleven entries per node and consistent parent/edge links. Reject malformed
/// fixtures before exposing a partial projection. Allocation behavior, borrowed
/// native lifetimes, and comparator short-circuit reads are outside this API.
pub fn map_tree_entries(
    nodes: &BTreeMap<u64, &[u8]>,
    root: u64,
    height: usize,
    count: usize,
) -> Result<Vec<Entry>, MapProjectionError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    // Each internal node has at least two children. Even the leaves alone
    // therefore require at least 2^height entries. Check before descending.
    if root == 0 || height >= nodes.len() || height > count.ilog2() as usize {
        return Err(MapProjectionError::InvalidNode);
    }
    let mut result = Vec::new();
    walk(
        nodes,
        root,
        height,
        None,
        count,
        &mut BTreeSet::new(),
        &mut result,
    )?;
    if result.len() != count {
        return Err(MapProjectionError::CountMismatch);
    }
    Ok(result)
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], MapProjectionError> {
    bytes
        .get(offset..offset + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(MapProjectionError::InvalidNode)
}

fn walk(
    nodes: &BTreeMap<u64, &[u8]>,
    address: u64,
    depth: usize,
    parent: Option<(u64, usize)>,
    count: usize,
    seen: &mut BTreeSet<u64>,
    out: &mut Vec<Entry>,
) -> Result<(), MapProjectionError> {
    if address == 0 || !seen.insert(address) {
        return Err(MapProjectionError::InvalidNode);
    }
    let bytes = nodes
        .get(&address)
        .ok_or(MapProjectionError::MissingNode(address))?;
    let length = u16::from_le_bytes(field(bytes, 0x13e)?) as usize;
    if length == 0 || length > 11 {
        return Err(MapProjectionError::InvalidNode);
    }
    let up = u64::from_le_bytes(field(bytes, 0)?);
    match parent {
        None if up != 0 => return Err(MapProjectionError::InvalidNode),
        Some((expected, edge))
            if up != expected || usize::from(u16::from_le_bytes(field(bytes, 0x13c)?)) != edge =>
        {
            return Err(MapProjectionError::InvalidNode)
        }
        _ => {}
    }
    for slot in 0..=length {
        if depth > 0 {
            let child = u64::from_le_bytes(field(bytes, 0x140 + slot * 8)?);
            walk(
                nodes,
                child,
                depth - 1,
                Some((address, slot)),
                count,
                seen,
                out,
            )?;
        }
        if slot < length {
            if out.len() == count {
                return Err(MapProjectionError::CountMismatch);
            }
            out.push(Entry {
                key: field(bytes, 0x60 + slot * 20)?,
                value: u64::from_le_bytes(field(bytes, 8 + slot * 8)?),
            });
        }
    }
    Ok(())
}
