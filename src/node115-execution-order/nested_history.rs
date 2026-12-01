//! Small-key projection inside the execution history producer's 0x22bad90 helper.
use super::Key;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, PartialEq, Eq)]
pub enum KeyProjectionError {
    LongSortRequired,
    MissingNode(u64),
    InvalidNode,
    CountMismatch,
}

/// For the recovered short-sort path, copy the declared nested tree's keys and return the
/// logical sequence consumed by `compare_keys`. Addresses are local fixture identifiers.
pub fn nested_history_keys(
    nodes: &BTreeMap<u64, &[u8]>,
    root: u64,
    height: usize,
    count: usize,
) -> Result<Vec<Key>, KeyProjectionError> {
    if count > 20 {
        return Err(KeyProjectionError::LongSortRequired);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if root == 0 || height >= nodes.len() || height > count {
        return Err(KeyProjectionError::InvalidNode);
    }
    let mut out = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    walk(nodes, root, height, None, count, &mut seen, &mut out)?;
    if out.len() != count {
        return Err(KeyProjectionError::CountMismatch);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}
fn get<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], KeyProjectionError> {
    data.get(offset..offset + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(KeyProjectionError::InvalidNode)
}
fn walk(
    nodes: &BTreeMap<u64, &[u8]>,
    address: u64,
    depth: usize,
    parent: Option<(u64, usize)>,
    count: usize,
    seen: &mut BTreeSet<u64>,
    out: &mut Vec<Key>,
) -> Result<(), KeyProjectionError> {
    if address == 0 || !seen.insert(address) {
        return Err(KeyProjectionError::InvalidNode);
    }
    let bytes = nodes
        .get(&address)
        .ok_or(KeyProjectionError::MissingNode(address))?;
    let length = u16::from_le_bytes(get(bytes, 0xe6)?) as usize;
    if length == 0 || length > 11 {
        return Err(KeyProjectionError::InvalidNode);
    }
    if let Some((up, edge)) = parent {
        if u64::from_le_bytes(get(bytes, 0)?) != up
            || usize::from(u16::from_le_bytes(get(bytes, 0xe4)?)) != edge
        {
            return Err(KeyProjectionError::InvalidNode);
        }
    }
    for slot in 0..=length {
        if depth > 0 {
            let child = u64::from_le_bytes(get(bytes, 0xe8 + slot * 8)?);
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
                return Err(KeyProjectionError::CountMismatch);
            }
            out.push(get(bytes, 8 + slot * 20)?);
        }
    }
    Ok(())
}
