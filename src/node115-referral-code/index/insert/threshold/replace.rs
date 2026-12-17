//! Join the occupied modification path to tree insertion.
use super::*;
use crate::{
    index::{compare_code, tree_position, ADDRESS_TREE, CODE_TREE},
    Status,
};

/// Nonzero mode on paired trees, or the existing conversion path. Requires
/// consistent, disjoint indexes. Unsupported deletion shapes and insufficient
/// split storage leave the snapshot untouched.
pub fn modify(
    state: &mut [u8],
    user: Address,
    requested: &str,
    quota: u64,
    memory: &mut BTreeMap<u64, Vec<u8>>,
    storage: TreeStorage,
) -> Result<ModifyOutcome, SnapshotError> {
    use ModifyOutcome::*;
    match modify_with_trees(state, user, requested, quota, memory, storage)? {
        ExistingReferrer => (),
        result => return Ok(result),
    }
    let (a, b) = state[0xf8..].split_at_mut(32);
    if word(b, 0)? != 1 << 63 {
        return occupied::modify(
            state,
            user,
            requested,
            quota,
            memory,
            storage.copies,
            [None; 2],
        );
    }
    if word(a, 0)? != 1 << 63 {
        return Ok(NeedsStorageOrTree);
    }
    let mut view: Allocations = memory.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    let (address, index) =
        tree_position(a, &view, ADDRESS_TREE, |v| Ok(v.cmp(&user)))?.ok_or(InvalidLayout)?;
    let offset = index * 80;
    let find = |name: &str| tree_position(b, &view, CODE_TREE, |v| compare_code(v, &view, name));
    let hit = find(requested)?;
    let owner = |(id, i): (u64, usize)| &view[&id][0x110 + i * 20..0x124 + i * 20];
    if hit.is_some_and(|pos| owner(pos) != user) {
        return Ok(Complete(Status::CodeTaken));
    }
    let count = word(b, 24)?;
    if count != word(a, 24)? {
        return Err(InvalidLayout);
    }
    if count <= 32 {
        return Ok(NeedsStorageOrTree);
    }
    ADDRESS.validate_tree(a, &view)?;
    CODE.validate_tree(b, &view)?;
    let (old, value) = occupied::string(&view[&address][offset..], &view)?;
    let (id, i) = find(old)?.ok_or(InvalidLayout)?;
    let node = view[&id];
    let (_, key) = occupied::string(&node[8 + i * 24..], &view)?;
    if owner((id, i)) != user
        || hit.is_some_and(|p| p != (id, i))
        || (key.is_some() && key == value)
    {
        return Err(InvalidLayout);
    }
    // An internal hit removes the rightmost pair below its left edge
    // (35b8def..35b8ef3). With no underflow the successor slot found
    // on ascent is exactly the original separator.
    let len = |v: &[u8]| u16::from_le_bytes(v[0x1ee..0x1f0].try_into().unwrap()) as usize;
    let mut separator = None;
    // The validated parent chain gives the remaining height even when
    // the snapshot retains spare bytes at the end of an allocation.
    let mut height = word(b, 16)?;
    let mut parent = word(node, 0)?;
    while parent != 0 {
        height -= 1;
        parent = word(view[&parent], 0)?;
    }
    let (id, i) = if height == 0 {
        (id, i)
    } else {
        let mut child = word(node, CODE.leaf + 8 * i)?;
        for _ in 1..height {
            let branch = view[&child];
            child = word(branch, CODE.leaf + 8 * len(branch))?;
        }
        let source = view[&child];
        let last = len(source) - 1;
        let mut replacement = node.to_vec();
        for (base, width) in [(8, 24), (0x110, 20)] {
            let from = base + last * width;
            let to = base + i * width;
            replacement[to..to + width].copy_from_slice(&source[from..from + width]);
        }
        separator = Some((id, replacement));
        (child, last)
    };
    let node = view[&id];
    let n = len(node);
    if n <= 5 {
        return Ok(NeedsStorageOrTree);
    }
    // 35a2678..35a2725. Stage the two memmoves in a private view so a
    // failed split cannot lose the old code or release either string.
    let mut leaf = node.to_vec();
    for (base, width) in [(8, 24), (0x110, 20)] {
        leaf.copy_within(base + (i + 1) * width..base + n * width, base + i * width);
    }
    leaf[0x1ee] = (n - 1) as u8;
    view.insert(id, &leaf);
    if let Some((parent, updated)) = &separator {
        view.insert(*parent, updated);
    }
    let mut header = b[..32].to_vec();
    put(&mut header, 24, count - 1);
    let copies = storage.copies;
    let pair = rows(user, requested, quota, copies)?;
    let Some(write) = CODE.stage(
        &header,
        &view,
        &pair.code,
        storage.split[1],
        storage.code,
        |v| compare_code(v, &view, requested),
    )?
    else {
        return Ok(NeedsStorageOrTree);
    };
    let mut ids = write.extra.clone();
    if !requested.is_empty() {
        ids.extend([copies.key, copies.value]);
    }
    validate(&ids, &view)?;
    drop(view);
    if let Some((parent, updated)) = separator {
        memory.insert(parent, updated);
    }
    memory.insert(id, leaf);
    write.apply(&mut header, memory);
    b[..32].copy_from_slice(&header);
    let record = &mut memory.get_mut(&address).unwrap()[offset..offset + 80];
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
