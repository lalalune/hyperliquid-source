//! Join the occupied modification path to tree insertion.
use super::*;
use crate::{
    index::{compare_code, tree_position, ADDRESS_TREE, CODE_TREE},
    Status,
};

/// Nonzero mode on paired trees, or the existing conversion path. Requires
/// consistent, disjoint indexes. Small trees requiring demotion and insufficient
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
    let address_nodes = ADDRESS.validate_tree(a, &view)?;
    let code_nodes = CODE.validate_tree(b, &view)?;
    if !address_nodes.is_disjoint(&code_nodes) {
        return Err(InvalidLayout);
    }
    let (old, value) = occupied::string(&view[&address][offset..], &view)?;
    let (id, i) = find(old)?.ok_or(InvalidLayout)?;
    let node = view[&id];
    let (_, key) = occupied::string(&node[8 + i * 24..], &view)?;
    if owner((id, i)) != user
        || hit.is_some_and(|p| p != (id, i))
        || (key.is_some() && key == value)
        || [key, value]
            .into_iter()
            .flatten()
            .any(|alloc| address_nodes.contains(&alloc) || code_nodes.contains(&alloc))
    {
        return Err(InvalidLayout);
    }
    // An internal hit removes the rightmost pair below its left edge
    // (35b8def..35b8ef3). Replace the separator before repair so that a
    // rotation through this same slot carries the predecessor down.
    let len = |v: &[u8]| u16::from_le_bytes(v[0x1ee..0x1f0].try_into().unwrap()) as usize;
    let mut changed = BTreeMap::new();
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
        changed.insert(id, replacement);
        (child, last)
    };
    let node = view[&id];
    let n = len(node);
    let mut rows_left = CODE.unpack(node)?;
    rows_left.remove(i);
    changed.insert(id, rewrite(node, &rows_left));
    let mut retired = Vec::new();
    let mut header = b[..32].to_vec();
    if n == 5 {
        if let Some(root) = repair(&view, &mut changed, &mut retired, id, false)? {
            // 3712ee4..3712f09 promotes edge zero before reinsertion.
            put(&mut header, 8, root);
            put(&mut header, 16, word(b, 16)? - 1);
        }
    }
    for (&id, updated) in &changed {
        view.insert(id, updated);
    }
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
    // Keep retired IDs reserved through storage validation.
    for id in retired {
        memory.remove(&id);
    }
    memory.extend(changed);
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

fn rewrite(original: &[u8], items: &[Vec<u8>]) -> Vec<u8> {
    let mut node = original.to_vec();
    node[0x1ee] = items.len() as u8;
    for (i, row) in items.iter().enumerate() {
        CODE.store(&mut node, i, row);
    }
    node
}

// A rotation between internal nodes transfers one edge along with the
// separator. Always update the staged child if removal already changed it.
fn edges(node: &[u8], n: usize) -> Result<Vec<u64>, SnapshotError> {
    (0..=n).map(|i| word(node, CODE.leaf + 8 * i)).collect()
}

fn stage_node(
    view: &Allocations<'_>,
    changed: &mut BTreeMap<u64, Vec<u8>>,
    id: u64,
    rows: &[Vec<u8>],
    children: &[u64],
) {
    let mut node = rewrite(changed.get(&id).map_or(view[&id], Vec::as_slice), rows);
    for (i, &child) in children.iter().enumerate() {
        put(&mut node, CODE.leaf + 8 * i, child);
        let link = changed
            .entry(child)
            .or_insert_with(|| view[&child].to_vec());
        put(link, 0, id);
        link[0x1ec] = i as u8;
    }
    changed.insert(id, node);
}

// 35a2cee ascends after a leaf merge. Both levels select the left
// sibling except at slot zero and count the separator toward capacity.
fn repair(
    view: &Allocations<'_>,
    changed: &mut BTreeMap<u64, Vec<u8>>,
    retired: &mut Vec<u64>,
    id: u64,
    internal: bool,
) -> Result<Option<u64>, SnapshotError> {
    let node = &changed[&id];
    let parent = word(node, 0)?;
    let slot = node[0x1ec] as usize;
    let branch = changed.get(&parent).map_or(view[&parent], Vec::as_slice);
    let cut = slot.saturating_sub(1);
    let mut keys = CODE.unpack(branch)?;
    let mut links = edges(branch, keys.len())?;
    let (left, right) = (links[cut], links[cut + 1]);
    let load = |child| {
        let data = changed.get(&child).map_or(view[&child], Vec::as_slice);
        let rows = CODE.unpack(data)?;
        let children = if internal {
            edges(data, rows.len())?
        } else {
            Vec::new()
        };
        Ok::<_, SnapshotError>((rows, children))
    };
    let (mut a, mut first) = load(left)?;
    let (mut b, mut second) = load(right)?;
    if a.len() + 1 + b.len() < 12 {
        let ascend = keys.len() == 5 && word(branch, 0)? != 0;
        a.push(keys.remove(cut));
        a.extend(b);
        // 35a3074..35a30af copies every right edge, including the last.
        first.extend(second);
        links.remove(cut + 1);
        stage_node(view, changed, left, &a, &first);
        changed.remove(&right);
        retired.push(right);
        if keys.is_empty() {
            // Only the root can have started with a single separator.
            put(changed.get_mut(&left).unwrap(), 0, 0);
            changed.remove(&parent);
            retired.push(parent);
            return Ok(Some(left));
        }
        stage_node(view, changed, parent, &keys, &links);
        return if ascend {
            repair(view, changed, retired, parent, true)
        } else {
            Ok(None)
        };
    }
    // 35a31b6 and 35a31d0 request five minus the deficient length.
    // A single deletion leaves four rows in a validated non-root node.
    if slot == 0 {
        a.push(core::mem::replace(&mut keys[cut], b.remove(0)));
        if internal {
            first.push(second.remove(0));
        }
    } else {
        b.insert(0, core::mem::replace(&mut keys[cut], a.pop().unwrap()));
        if internal {
            second.insert(0, first.pop().unwrap());
        }
    }
    changed.insert(parent, rewrite(branch, &keys));
    stage_node(view, changed, left, &a, &first);
    stage_node(view, changed, right, &b, &second);
    Ok(None)
}
