//! Key projection inside the execution history producer's 0x22bad90 helper.
use super::Key;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, PartialEq, Eq)]
pub enum KeyProjectionError {
    MissingNode(u64),
    InvalidNode,
    CountMismatch,
}

/// Copy the declared nested tree's keys and return the
/// logical sequence consumed by `compare_keys`. Addresses are local fixture identifiers.
/// A nonempty image starts at a parentless root and must contain enough distinct nodes
/// and keys for the declared depth. The root's parent-edge field has no meaning.
pub fn nested_history_keys(
    nodes: &BTreeMap<u64, &[u8]>,
    root: u64,
    height: usize,
    count: usize,
) -> Result<Vec<Key>, KeyProjectionError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if root == 0 || height >= nodes.len() || height > count {
        return Err(KeyProjectionError::InvalidNode);
    }
    // Each internal node has at least two children. Even the smallest
    // tree needs 2^height leaves. Bound recursion before following edges.
    if height > nodes.len().ilog2() as usize {
        return Err(KeyProjectionError::InvalidNode);
    }
    // A malformed descriptor cannot justify a reservation beyond the image.
    if count > nodes.len().saturating_mul(11) || count > isize::MAX as usize / size_of::<Key>() {
        return Err(KeyProjectionError::CountMismatch);
    }
    let mut out = Vec::with_capacity(count);
    let mut seen = BTreeSet::new();
    walk(nodes, root, height, None, count, &mut seen, &mut out)?;
    if out.len() != count {
        return Err(KeyProjectionError::CountMismatch);
    }
    // 0x22baf11 selects stable driftsort from 21 keys onwards.
    out.sort();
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
    let actual_parent = u64::from_le_bytes(get(bytes, 0)?);
    match parent {
        None if actual_parent != 0 => return Err(KeyProjectionError::InvalidNode),
        Some((up, edge))
            if actual_parent != up
                || usize::from(u16::from_le_bytes(get(bytes, 0xe4)?)) != edge =>
        {
            return Err(KeyProjectionError::InvalidNode);
        }
        _ => {}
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_visits_left_child_separator_then_right_child_before_sorting() {
        let mut bytes = [[0_u8; 0xf8]; 3];
        for (index, key) in [2, 1, 3].into_iter().enumerate() {
            bytes[index][8] = key;
            bytes[index][0xe6] = 1;
        }
        bytes[0][0xe8] = 2;
        bytes[0][0xf0] = 3;
        bytes[1][0] = 1;
        bytes[2][0] = 1;
        bytes[2][0xe4] = 1;
        let nodes = BTreeMap::from([
            (1, bytes[0].as_slice()),
            (2, bytes[1].as_slice()),
            (3, bytes[2].as_slice()),
        ]);
        let mut keys = Vec::new();
        walk(&nodes, 1, 1, None, 3, &mut BTreeSet::new(), &mut keys).unwrap();
        assert_eq!(keys.iter().map(|key| key[0]).collect::<Vec<_>>(), [1, 2, 3]);
    }
}
