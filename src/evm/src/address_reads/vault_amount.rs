//! Node #115, 0x44ab020. The caller supplies signed account valuations
//! (0x44a9430) and the pointed-to address set in the same snapshot.
use super::{
    vault_lockup::{SnapshotError, Users},
    vault_rows::VaultPayload,
};
use std::collections::{BTreeMap, BTreeSet};

fn word(row: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap())
}

/// Amount callback for 0x0802. The native overflow notification has no
/// representation in this value-only adapter. InvalidNode denotes an
/// inconsistent offline snapshot, not a native precompile error.
pub fn follower_equity(
    payload: &VaultPayload,
    users: &Users<'_>,
    key: &[u8; 20],
    nodes: &BTreeMap<u64, &[u8]>,
    mut amount: impl FnMut(&[u8; 20]) -> i64,
) -> Result<u64, SnapshotError> {
    let Some(user) = users.find(payload, key)? else {
        return Ok(0);
    };
    let share = f64::from_bits(word(user, 0));
    let mut sum = amount(payload[140..160].try_into().unwrap());
    let root = word(payload, 8);
    let mut remaining = word(payload, 24);
    if payload[..4] == 2u32.to_le_bytes() && root != 0 && remaining != 0 {
        // In-order traversal. A frame alternates child edges and keys.
        // Reconstruct the return path locally instead of following parent pointers.
        let mut stack = vec![(root, word(payload, 16), 0usize)];
        let mut seen = BTreeSet::new();
        while remaining != 0 {
            let (id, height, step) = stack.pop().ok_or(SnapshotError::InvalidNode(root))?;
            let invalid = || SnapshotError::InvalidNode(id);
            let node = *nodes.get(&id).ok_or_else(invalid)?;
            if id == 0 || node.len() < 0xe8 || (step == 0 && !seen.insert(id)) {
                return Err(invalid());
            }
            let count = u16::from_le_bytes([node[0xe6], node[0xe7]]) as usize;
            if count > 11 {
                return Err(invalid());
            }
            let i = step / 2;
            if step < 2 * count {
                stack.push((id, height, step + 1));
            }
            if step % 2 == 0 {
                if height != 0 {
                    let edge = 0xe8 + 8 * i;
                    if node.len() < edge + 8 {
                        return Err(invalid());
                    }
                    stack.push((word(node, edge), height - 1, 0));
                }
            } else {
                let start = 8 + 20 * i;
                sum = sum.saturating_add(amount(node[start..start + 20].try_into().unwrap()));
                remaining -= 1;
            }
        }
    }
    let scaled = share * sum as f64;
    Ok(if scaled.is_finite() {
        (scaled as i64).max(0) as u64
    } else {
        0
    })
}
