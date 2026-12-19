//! Nonzero-mode continuation for consistent paired referral indexes.
use super::*;
use crate::Status;

pub(super) fn string<'a>(
    slot: &[u8],
    view: &Allocations<'a>,
) -> Result<(&'a str, Option<u64>), SnapshotError> {
    let (cap, id, len) = (word(slot, 0)?, word(slot, 8)?, word(slot, 16)?);
    if len > cap {
        return Err(InvalidLayout);
    }
    if cap == 0 {
        return Ok(("", None));
    }
    let data = view.get(&id).ok_or(MissingAllocation)?;
    if data.len() < cap as usize {
        return Err(Truncated);
    }
    Ok((
        core::str::from_utf8(&data[..len as usize]).map_err(|_| InvalidLayout)?,
        Some(id),
    ))
}

/// Includes vacant writes via modify_with_buffers. Requires a one-to-one
/// mapping with independently owned strings. Supports an address tree
/// above the demotion threshold. Code trees support foreign-owner
/// rejection only. Use modify_with_trees for vacant tree insertion.
/// Snapshot errors are atomic.
pub fn modify(
    state: &mut [u8],
    user: Address,
    requested: &str,
    quota: u64,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    copies: Copies,
    buffers: [Option<u64>; 2],
) -> Result<ModifyOutcome, SnapshotError> {
    use super::super::{compare_code, tree_position, ADDRESS_TREE, CODE_TREE};
    use ModifyOutcome::*;
    if requested.len() > 100 {
        return Ok(Complete(Status::CodeTooLong));
    }
    let a = state.get(0xf8..).ok_or(Truncated)?;
    let tree = word(a, 0)? == 1 << 63;
    if !tree {
        match modify_with_buffers(state, user, requested, quota, memory, copies, buffers)? {
            ExistingReferrer => (),
            result => return Ok(result),
        }
    } else if word(a, 24)? < 32 {
        return Ok(NeedsStorageOrTree);
    }
    let view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let (a, b) = state[0xf8..].split_at_mut(32);
    let (left, start) = if tree {
        let Some((node, i)) = tree_position(a, &view, ADDRESS_TREE, |key| Ok(key.cmp(&user)))?
        else {
            return Ok(NeedsStorageOrTree);
        };
        (node, i * 80)
    } else {
        let Entry::Occupied(i) = referrer(a, &view, &user)? else {
            return Err(InvalidLayout);
        };
        (
            word(a, 8)?,
            (word(a, 16)? as usize + i) % word(a, 0)? as usize * 104 + 24,
        )
    };
    if word(b, 0)? == 1 << 63 {
        // Inline read at 0x3c1980f, before any old-key removal or demotion.
        if let Some((node, i)) = tree_position(b, &view, CODE_TREE, |slot| {
            compare_code(slot, &view, requested)
        })? {
            let owner = 0x110 + i * 20;
            if view[&node][owner..owner + 20] != user {
                return Ok(Complete(Status::CodeTaken));
            }
        }
        return Ok(NeedsStorageOrTree);
    }
    if word(b, 24)? > 64 {
        return Ok(NeedsStorageOrTree);
    }
    let right = word(b, 8)?;
    let left_nodes = if tree {
        threshold::address_tree_nodes(a, &view)?
    } else {
        alloc::collections::BTreeSet::from([left])
    };
    if left_nodes.contains(&right) || word(a, 24)? != word(b, 24)? {
        return Err(InvalidLayout);
    }
    let n = word(b, 24)? as usize;
    let cap = word(b, 0)? as usize;
    let head = word(b, 16)? as usize;
    let offset = |j: usize| (head + j) % cap * 48;
    let entry = code(b, &view, requested)?;
    let data = view[&right];
    if let Entry::Occupied(j) = entry {
        if data[offset(j) + 24..offset(j) + 44] != user {
            return Ok(Complete(Status::CodeTaken));
        }
    }
    let (old, value) = string(&view[&left][start..], &view)?;
    let Entry::Occupied(j) = code(b, &view, old)? else {
        return Err(InvalidLayout);
    };
    let slot = &data[offset(j)..offset(j) + 48];
    let (_, key) = string(slot, &view)?;
    if slot[24..44] != user
        || (key.is_some() && key == value)
        || [key, value]
            .into_iter()
            .flatten()
            .any(|id| left_nodes.contains(&id) || id == right)
    {
        return Err(InvalidLayout);
    }
    let position = match entry {
        Entry::Occupied(k) if k == j => j,
        Entry::Occupied(_) => return Err(InvalidLayout),
        Entry::Vacant(k) => k - usize::from(k > j),
    };
    let pair = rows(user, requested, quota, copies)?;
    if !requested.is_empty()
        && [copies.key, copies.value]
            .iter()
            .any(|id| view.contains_key(id))
    {
        return Err(InvalidLayout);
    }
    drop(view);
    // 0x3c19d5f chooses the prefix on ties. Dead slots are unspecified.
    let data = memory.get_mut(&right).unwrap();
    let front = j <= n - 1 - j;
    if front {
        for k in (0..j).rev() {
            data.copy_within(offset(k)..offset(k) + 48, offset(k + 1));
        }
    } else {
        for k in j + 1..n {
            data.copy_within(offset(k)..offset(k) + 48, offset(k - 1));
        }
    }
    Slot::<48> {
        base: right,
        capacity: cap,
        head: (head + usize::from(front)) % cap,
        count: n - 1,
        position,
    }
    .write(b, data, pair.code);
    let record = &mut memory.get_mut(&left).unwrap()[start..start + 80];
    record[..24].copy_from_slice(&pair.referrer[24..48]);
    record[64..72].fill(0);
    record[72..].copy_from_slice(&quota.to_le_bytes());
    for id in [key, value].into_iter().flatten() {
        memory.remove(&id);
    }
    if !requested.is_empty() {
        for id in [copies.key, copies.value] {
            memory.insert(id, requested.as_bytes().to_vec());
        }
    }
    Ok(Complete(Status::Accepted))
}
