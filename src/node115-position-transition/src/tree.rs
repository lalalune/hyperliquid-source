//! Promoted position storage at #115 VA 0x3cd286e.
//! Pointers in the supplied image are rebased to byte offsets, zero is null.
//! Requires valid ordered nodes and disjoint allocations. Bounds checks are
//! local safeguards, not a validator for arbitrary process images.

const COUNT: usize = 0x322;
const KEYS: usize = 0x2c8;
const CHILDREN: usize = 0x328;
const CAPACITY: usize = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Occupied {
        node: usize,
        height: usize,
        slot: usize,
    },
    Vacant {
        leaf: usize,
        slot: usize,
    },
    NoRoot,
}

fn word(image: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        image.get(offset..)?.first_chunk().copied()?,
    ))
}

fn length(node: &[u8]) -> Option<usize> {
    let n = u16::from_le_bytes(*node.get(COUNT..)?.first_chunk()?) as usize;
    (n <= CAPACITY).then_some(n)
}

/// Search from the tree header (collection +8) after representation dispatch.
/// Missing storage or impossible counts return None. Only visited nodes matter.
pub fn search(image: &[u8], header: usize, key: u64) -> Option<Entry> {
    let tree = image.get(header..)?;
    let mut node = usize::try_from(word(tree, 0)?).ok()?;
    if node == 0 {
        return Some(Entry::NoRoot);
    }
    let mut height = usize::try_from(word(tree, 8)?).ok()?;
    if height >= image.len() / CHILDREN {
        return None;
    }
    loop {
        let data = image.get(node..)?;
        let count = length(data)?;
        let mut slot = 0;
        while slot < count {
            match key.cmp(&word(data, KEYS + slot * 8)?) {
                std::cmp::Ordering::Equal => return Some(Entry::Occupied { node, height, slot }),
                std::cmp::Ordering::Less => break,
                std::cmp::Ordering::Greater => slot += 1,
            }
        }
        if height == 0 {
            return Some(Entry::Vacant { leaf: node, slot });
        }
        node = usize::try_from(word(data, CHILDREN + slot * 8)?).ok()?;
        if node == 0 {
            return None;
        }
        height -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_path_is_distinct_from_vacancy() {
        let mut image = [0; 2048];
        assert_eq!(search(&image, 0, 3), Some(Entry::NoRoot));
        image[0] = 32;
        image[8] = 1;
        assert_eq!(search(&image, 0, 3), None);
        image[8] = 0;
        image[32 + COUNT] = 12;
        assert_eq!(search(&image, 0, 3), None);
        image[32 + COUNT] = 0;
        assert_eq!(search(&image[..32 + COUNT + 1], 0, 3), None);
        assert_eq!(
            search(&image, 0, 3),
            Some(Entry::Vacant { leaf: 32, slot: 0 })
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    InvalidImage,
    NeedsRoot,
    NeedsSplit,
}

/// Physical tree arm of 0x3cd9410, for valid disjoint rebased allocations.
/// Returns the old 64-byte position on a hit and None for the vacant marker.
/// Leaves the image untouched when allocation or splitting would be needed.
/// This layer updates the tree length only, independent of the active count.
pub fn upsert(
    image: &mut [u8],
    header: usize,
    key: u64,
    row: [u8; 64],
) -> Result<Option<[u8; 64]>, UpdateError> {
    use UpdateError::*;
    match search(image, header, key).ok_or(InvalidImage)? {
        Entry::NoRoot => Err(NeedsRoot),
        Entry::Occupied { node, slot, .. } => {
            let offset = node + slot * 64;
            let target = image[offset..]
                .first_chunk_mut::<64>()
                .ok_or(InvalidImage)?;
            Ok(Some(std::mem::replace(target, row)))
        }
        Entry::Vacant { leaf, slot } => {
            let total = word(&image[header..], 16).ok_or(InvalidImage)?;
            let data = image[leaf..]
                .first_chunk_mut::<CHILDREN>()
                .ok_or(InvalidImage)?;
            let n = length(data).ok_or(InvalidImage)?;
            if n == CAPACITY {
                return Err(NeedsSplit);
            }
            let k = KEYS + slot * 8;
            data.copy_within(k..KEYS + n * 8, k + 8);
            data[k..k + 8].copy_from_slice(&key.to_le_bytes());
            let pos = slot * 64;
            data.copy_within(pos..n * 64, pos + 64);
            data[pos..pos + 64].copy_from_slice(&row);
            data[COUNT..COUNT + 2].copy_from_slice(&((n + 1) as u16).to_le_bytes());
            image[header + 16..header + 24].copy_from_slice(&total.wrapping_add(1).to_le_bytes());
            Ok(None)
        }
    }
}

#[cfg(test)]
#[test]
fn full_leaf_still_permits_replacement() {
    let mut image = [0; 1024];
    assert_eq!(
        upsert(&mut image, 8, 7, [1; 64]),
        Err(UpdateError::NeedsRoot)
    );
    image[8] = 64;
    image[24] = 11;
    image[64 + COUNT] = 11;
    for i in 0..11 {
        image[64 + KEYS + i * 8] = i as u8;
    }
    let before = image;
    assert_eq!(
        upsert(&mut image, 8, 11, [1; 64]),
        Err(UpdateError::NeedsSplit)
    );
    assert_eq!(image, before);
    assert_eq!(upsert(&mut image, 8, 10, [1; 64]), Ok(Some([0; 64])));
    assert_eq!(image[24], 11);
    assert_eq!(&image[704..768], &[1; 64]);
}

/// Update a promoted tree, appending fresh storage to the rebased image
/// on first use or when splitting a leaf and its full ancestors.
/// Fresh bytes are zero-filled for deterministic offline use.
/// The caller supplies an eight-byte aligned image length for allocation.
pub fn upsert_growing(
    image: &mut Vec<u8>,
    header: usize,
    key: u64,
    row: [u8; 64],
) -> Result<Option<[u8; 64]>, UpdateError> {
    match upsert(image, header, key, row) {
        Err(UpdateError::NeedsRoot) => {
            let root = image.len();
            if !root.is_multiple_of(8) || word(&image[header..], 16).is_none() {
                return Err(UpdateError::InvalidImage);
            }
            image.resize(root + CHILDREN, 0);
            image[header..header + 8].copy_from_slice(&root.to_le_bytes());
            image[header + 8..header + 16].fill(0);
            upsert(image, header, key, row)
        }
        Err(UpdateError::NeedsSplit) => {
            let Some(Entry::Vacant { leaf, slot }) = search(image, header, key) else {
                return Err(UpdateError::InvalidImage);
            };
            split_path(image, header, leaf, slot)?;
            // The promoted key is always an existing key. Searching the
            // new root routes the vacancy to the corresponding local slot.
            upsert(image, header, key, row)
        }
        other => other,
    }
}

#[cfg(test)]
#[test]
fn first_insert_initializes_height_and_reuses_leaf() {
    let mut data = vec![0; 32];
    data[16..24].fill(255);
    assert_eq!(upsert_growing(&mut data, 8, 9, [7; 64]), Ok(None));
    assert_eq!(upsert_growing(&mut data, 8, 4, [1; 64]), Ok(None));
    assert_eq!(upsert_growing(&mut data, 8, 9, [3; 64]), Ok(Some([7; 64])));
    assert_eq!(data.len(), 32 + CHILDREN);
    assert_eq!(word(&data, 16), Some(0));
    assert_eq!(word(&data, 24), Some(2));
    let mut short = vec![0; 24];
    assert_eq!(
        upsert_growing(&mut short, 8, 1, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(short, vec![0; 24]);
}

/// Reserve siblings in the target's bottom-up allocation order. Split
/// from the top down so each promoted row can go directly into its
/// final parent before a lower split can overwrite its old storage.
fn split_path(
    image: &mut Vec<u8>,
    header: usize,
    leaf: usize,
    slot: usize,
) -> Result<(), UpdateError> {
    use UpdateError::InvalidImage;
    let height = word(image, header + 8).ok_or(InvalidImage)? as usize;
    let mut end = image.len();
    if !end.is_multiple_of(8) {
        return Err(InvalidImage);
    }
    let mut plan = Vec::new();
    let mut left = leaf;
    let mut vacancy = slot;
    let mut new_root = None;
    loop {
        let level = plan.len();
        let pivot = match vacancy {
            0..=4 => 4,
            5 | 6 => 5,
            _ => 6,
        };
        let promoted = left + pivot * 64;
        if image[promoted..promoted + 4] == 2u32.to_le_bytes() {
            return Err(InvalidImage);
        }
        plan.push((left, pivot, end));
        end += if level == 0 { CHILDREN } else { INTERNAL };
        let parent = word(image, left + PARENT).ok_or(InvalidImage)? as usize;
        if level == height {
            if parent != 0 || word(image, header) != Some(left as u64) {
                return Err(InvalidImage);
            }
            new_root = Some(end);
            end += INTERNAL;
            break;
        }
        if parent == 0 {
            return Err(InvalidImage);
        }
        let data = image
            .get(parent..)
            .and_then(|p| p.get(..INTERNAL))
            .ok_or(InvalidImage)?;
        let n = length(data).ok_or(InvalidImage)?;
        vacancy = edge_index(image, left);
        if vacancy > n || word(data, CHILDREN + 8 * vacancy) != Some(left as u64) {
            return Err(InvalidImage);
        }
        for i in 0..=n {
            let child = usize::try_from(word(data, CHILDREN + 8 * i).ok_or(InvalidImage)?)
                .map_err(|_| InvalidImage)?;
            let size = if level == 0 { CHILDREN } else { INTERNAL };
            if child == 0
                || child == parent
                || child > image.len() - size
                || word(image, child + PARENT) != Some(parent as u64)
                || edge_index(image, child) != i
            {
                return Err(InvalidImage);
            }
        }
        if n < CAPACITY {
            let mut ancestor = parent;
            for cur_level in level + 1..=height {
                let anc_parent =
                    usize::try_from(word(image, ancestor + PARENT).ok_or(InvalidImage)?)
                        .map_err(|_| InvalidImage)?;
                if cur_level == height {
                    if anc_parent != 0 || word(image, header) != Some(ancestor as u64) {
                        return Err(InvalidImage);
                    }
                    break;
                }
                if anc_parent == 0 {
                    return Err(InvalidImage);
                }
                let anc_data = image
                    .get(anc_parent..)
                    .and_then(|p| p.get(..INTERNAL))
                    .ok_or(InvalidImage)?;
                let anc_n = length(anc_data).ok_or(InvalidImage)?;
                let anc_edge = edge_index(image, ancestor);
                if anc_edge > anc_n
                    || word(anc_data, CHILDREN + 8 * anc_edge) != Some(ancestor as u64)
                {
                    return Err(InvalidImage);
                }
                ancestor = anc_parent;
            }
            break;
        }
        left = parent;
    }
    image.resize(end, 0);
    if let Some(root) = new_root {
        image[header..header + 8].copy_from_slice(&root.to_le_bytes());
        image[header + 8..header + 16].copy_from_slice(&(height + 1).to_le_bytes());
        link_child(image, root, 0, left);
    }
    for (level, (left, pivot, right)) in plan.into_iter().enumerate().rev() {
        let k = left + KEYS + pivot * 8;
        image.copy_within(k + 8..left + KEYS + CAPACITY * 8, right + KEYS);
        image.copy_within(left + (pivot + 1) * 64..left + CAPACITY * 64, right);
        set_count(image, left, pivot);
        set_count(image, right, CAPACITY - pivot - 1);
        if level != 0 {
            // The right node inherits one more child than separator.
            for old in pivot + 1..=CAPACITY {
                let child = word(image, left + CHILDREN + 8 * old).unwrap() as usize;
                link_child(image, right, old - pivot - 1, child);
            }
        }
        let parent = word(image, left + PARENT).unwrap() as usize;
        let n = length(&image[parent..]).unwrap();
        let edge = edge_index(image, left);
        insert_pivot(image, parent, n, edge, left, pivot, right);
    }
    Ok(())
}

fn edge_index(image: &[u8], node: usize) -> usize {
    u16::from_le_bytes(image[node + EDGE..node + EDGE + 2].try_into().unwrap()) as usize
}

const PARENT: usize = 0x2c0;
const EDGE: usize = 0x320;
const INTERNAL: usize = CHILDREN + (CAPACITY + 1) * 8;

fn set_count(image: &mut [u8], node: usize, n: usize) {
    image[node + COUNT..node + COUNT + 2].copy_from_slice(&(n as u16).to_le_bytes());
}

fn link_child(image: &mut [u8], parent: usize, index: usize, child: usize) {
    let link = parent + CHILDREN + 8 * index;
    image[link..link + 8].copy_from_slice(&child.to_le_bytes());
    image[child + PARENT..child + PARENT + 8].copy_from_slice(&parent.to_le_bytes());
    let edge = index as u16;
    image[child + EDGE..child + EDGE + 2].copy_from_slice(&edge.to_le_bytes());
}

// At 0x34f7c5b the left edge stays put. Move the remaining edges
// backwards so each child can be relinked before its old slot is reused.
fn insert_pivot(
    image: &mut [u8],
    parent: usize,
    n: usize,
    edge: usize,
    left: usize,
    pivot: usize,
    right: usize,
) {
    for i in (edge + 1..=n).rev() {
        let child = word(image, parent + CHILDREN + 8 * i).unwrap() as usize;
        link_child(image, parent, i + 1, child);
    }
    link_child(image, parent, edge + 1, right);
    for (base, width) in [(KEYS, 8), (0, 64)] {
        let source = left + base + pivot * width;
        let dest = parent + base + edge * width;
        image.copy_within(dest..parent + base + n * width, dest + width);
        image.copy_within(source..source + width, dest);
    }
    set_count(image, parent, n + 1);
}

#[cfg(test)]
#[test]
fn split_rejects_a_sentinel_and_checks_the_parent_edge() {
    let mut image = vec![0; 32];
    for key in 0..11 {
        upsert_growing(&mut image, 8, key, [0; 64]).unwrap();
    }
    let pivot = 32 + 6 * 64;
    image[pivot] = 2;
    let before = image.clone();
    assert_eq!(
        upsert_growing(&mut image, 8, 11, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(image, before);
    image[pivot] = 0;
    for key in 11..18 {
        upsert_growing(&mut image, 8, key, [0; 64]).unwrap();
    }
    assert!(matches!(
        search(&image, 8, 6),
        Some(Entry::Occupied {
            height: 1,
            slot: 0,
            ..
        })
    ));
    image[840 + EDGE] = 0;
    let before = image.clone();
    assert_eq!(
        upsert_growing(&mut image, 8, 18, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(image, before);
    image[840 + EDGE] = 1;
    assert_eq!(upsert_growing(&mut image, 8, 18, [0; 64]), Ok(None));
    assert_eq!(word(&image, 1648 + KEYS + 8), Some(13));
    assert_eq!(word(&image, 24), Some(19));
}

#[cfg(test)]
#[test]
fn repeated_left_splits_reindex_the_old_rightmost_leaf() {
    let mut image = vec![0; 32];
    for key in (0..82).rev() {
        upsert_growing(&mut image, 8, key, [key as u8; 64]).unwrap();
    }
    assert_eq!(image[840 + EDGE], 11);
    for key in 0..82 {
        assert_eq!(
            upsert_growing(&mut image, 8, key, [0; 64]),
            Ok(Some([key as u8; 64]))
        );
    }
}

#[cfg(test)]
#[test]
fn cascade_rejects_an_absent_internal_pivot_before_mutation() {
    let mut image = vec![0; 32];
    for key in 0..88 {
        upsert_growing(&mut image, 8, key, [0; 64]).unwrap();
    }
    let pivot = 1648 + 6 * 64;
    image[pivot] = 2;
    let before = image.clone();
    assert_eq!(
        upsert_growing(&mut image, 8, 88, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(image, before);
    image[pivot] = 0;
    upsert_growing(&mut image, 8, 88, [0; 64]).unwrap();
    assert_eq!(word(&image, 16), Some(2));
    assert_eq!(word(&image, 24), Some(89));
    assert!(matches!(
        search(&image, 8, 48),
        Some(Entry::Occupied {
            height: 2,
            slot: 0,
            ..
        })
    ));
}

/// Bulk construction at 0x3577680 for the sorted run from a position ring.
/// Build the collection prefix (including its unchanged active count) and
/// append successful zero-filled allocations in target order. This bounded
/// path needs at most one internal level. Tags 2 and 3 are iterator markers.
pub fn bulk_from_sorted(rows: &[(u64, [u8; 64])], active: u64) -> Option<Vec<u8>> {
    if !(1..=64).contains(&rows.len())
        || rows.windows(2).any(|w| w[0].0 >= w[1].0)
        || rows
            .iter()
            .any(|(_, row)| !matches!(&row[..4], [0 | 1, 0, 0, 0]))
    {
        return None;
    }
    let first = 40;
    let mut image = vec![0; first + CHILDREN];
    let mut leaf = first;
    let mut root = first;
    let mut separators = 0;
    let mut used = 0;
    for &(key, row) in rows {
        let (node, slot) = if used == CAPACITY {
            if root == first {
                root = image.len();
                image.resize(root + INTERNAL, 0);
                link_child(&mut image, root, 0, first);
            }
            leaf = image.len();
            image.resize(leaf + CHILDREN, 0);
            separators += 1;
            link_child(&mut image, root, separators, leaf);
            used = 0;
            (root, separators - 1)
        } else {
            used += 1;
            (leaf, used - 1)
        };
        let k = node + KEYS + slot * 8;
        image[k..k + 8].copy_from_slice(&key.to_le_bytes());
        let pos = node + slot * 64;
        image[pos..pos + 64].copy_from_slice(&row);
        set_count(&mut image, node, slot + 1);
    }
    // Rotate through the final separator, preserving inactive left slots.
    let minimum = CAPACITY / 2;
    if separators != 0 && used < minimum {
        let left = word(&image, root + CHILDREN + (separators - 1) * 8)? as usize;
        let take = minimum - used;
        let pivot = CAPACITY - take;
        for (base, stride) in [(KEYS, 8), (0, 64)] {
            let dst = leaf + base;
            let src = left + base + pivot * stride;
            let mid = root + base + (separators - 1) * stride;
            image.copy_within(dst..dst + used * stride, dst + take * stride);
            image.copy_within(src + stride..src + take * stride, dst);
            image.copy_within(mid..mid + stride, dst + (take - 1) * stride);
            image.copy_within(src..src + stride, mid);
        }
        set_count(&mut image, left, pivot);
        set_count(&mut image, leaf, minimum);
    }
    image[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    image[8..16].copy_from_slice(&root.to_le_bytes());
    image[16] = u8::from(root != first);
    image[24..32].copy_from_slice(&rows.len().to_le_bytes());
    image[32..40].copy_from_slice(&active.to_le_bytes());
    Some(image)
}

#[cfg(test)]
#[test]
fn bulk_requires_a_nonempty_sorted_live_run() {
    let a = (1, [0; 64]);
    let mut marker = a;
    marker.1[0] = 3;
    for rows in [&[][..], &[a, a], &[(2, a.1), a], &[marker], &[a; 65]] {
        assert!(bulk_from_sorted(rows, 0).is_none());
    }
    let rows: Vec<_> = (0..64).map(|i| (i, a.1)).collect();
    let mut image = bulk_from_sorted(&rows, 7).unwrap();
    for i in 0..64 {
        assert_eq!(upsert(&mut image, 8, i, [1; 64]), Ok(Some(a.1)));
    }
    assert_eq!(word(&image, 32), Some(7));
}

mod consume {
    //! Forward-only consuming traversal at #115 VA 0x390eca0.
    use super::{CHILDREN, INTERNAL, KEYS, PARENT, UpdateError, edge_index, length, word};

    #[derive(Debug, PartialEq, Eq)]
    pub enum Visit {
        Row {
            node: usize,
            height: usize,
            slot: usize,
            key: u64,
            bytes: [u8; 64],
        },
        Release {
            node: usize,
            size: usize,
        },
    }

    /// Project a complete forward drain of a valid rebased collection, including
    /// the final next() that releases the right spine. Release is observational:
    /// the image stays readable. An invalid image may have emitted a prefix.
    pub fn consume_order(image: &[u8], mut emit: impl FnMut(Visit)) -> Result<(), UpdateError> {
        use UpdateError::InvalidImage;
        if word(image, 0) != Some(1 << 63) || image.len() < 40 {
            return Err(InvalidImage);
        }
        let root = word(image, 8).unwrap() as usize;
        let height = word(image, 16).unwrap() as usize;
        let mut remaining = word(image, 24).unwrap();
        if root != 0 {
            // A valid B-tree with u64 length cannot reach 64 internal levels.
            if height >= 64 {
                return Err(InvalidImage);
            }
            walk(image, root, height, 0, 0, &mut remaining, &mut emit).ok_or(InvalidImage)?;
        }
        if remaining != 0 {
            return Err(InvalidImage);
        }
        Ok(())
    }

    // Equivalent to ascending through exhausted right edges until a separator
    // remains, then descending edge zero of its right subtree.
    fn walk(
        image: &[u8],
        node: usize,
        height: usize,
        parent: usize,
        edge: usize,
        remaining: &mut u64,
        emit: &mut impl FnMut(Visit),
    ) -> Option<()> {
        let size = if height == 0 { CHILDREN } else { INTERNAL };
        let data = image.get(node..)?.get(..size)?;
        if node < 40
            || word(data, PARENT)? != parent as u64
            || (parent != 0 && edge_index(image, node) != edge)
        {
            return None;
        }
        let count = length(data)?;
        for slot in 0..=count {
            if height != 0 {
                let child = word(data, CHILDREN + 8 * slot)? as usize;
                walk(image, child, height - 1, node, slot, remaining, emit)?;
            }
            if slot < count {
                *remaining = remaining.checked_sub(1)?;
                emit(Visit::Row {
                    node,
                    height,
                    slot,
                    key: word(data, KEYS + 8 * slot)?,
                    bytes: *data[64 * slot..].first_chunk()?,
                });
            }
        }
        emit(Visit::Release { node, size });
        Some(())
    }

    #[test]
    fn invalid_links_and_length_fail() {
        let rows: Vec<_> = (0..12).map(|i| (i, [0; 64])).collect();
        let image = super::bulk_from_sorted(&rows, 0).unwrap();
        assert!(consume_order(&image, |_| {}).is_ok());
        for index in [0, 16, 24, 40 + PARENT, 40 + super::EDGE, 40 + super::COUNT] {
            let mut broken = image.clone();
            broken[index] ^= 255;
            assert_eq!(
                consume_order(&broken, |_| {}),
                Err(UpdateError::InvalidImage)
            );
        }
    }
}
pub use consume::{Visit, consume_order};

/// Temporary position tree for the first merge pass (0x4205f75).
/// Rebase fresh allocations in request order. The iterator has no activity
/// field, so the enclosing image uses zero there. Requires disjoint nodes.
pub fn merge_snapshot(image: &[u8]) -> Result<Vec<u8>, UpdateError> {
    use UpdateError::InvalidImage;
    if image.len() < 40 || word(image, 0) != Some(1 << 63) {
        return Err(InvalidImage);
    }
    let mut out = vec![0; 40];
    out[..8].copy_from_slice(&image[..8]);
    if word(image, 24) == Some(0) {
        return Ok(out);
    }
    let height = word(image, 16).unwrap() as usize;
    if height >= 64 {
        return Err(InvalidImage);
    }
    let root_src = usize::try_from(word(image, 8).unwrap()).map_err(|_| InvalidImage)?;
    let (root, total) = clone_branch(image, root_src, height, 0, 0, &mut out)
        .ok_or(InvalidImage)?;
    out[8..16].copy_from_slice(&root.to_le_bytes());
    out[16..24].copy_from_slice(&height.to_le_bytes());
    out[24..32].copy_from_slice(&total.to_le_bytes());
    Ok(out)
}

fn clone_branch(
    image: &[u8],
    source: usize,
    height: usize,
    parent: usize,
    expected_edge: usize,
    out: &mut Vec<u8>,
) -> Option<(usize, usize)> {
    let size = if height == 0 { CHILDREN } else { INTERNAL };
    let data = image.get(source..)?.get(..size)?;
    if source < 40
        || word(data, PARENT)? != parent as u64
        || (parent != 0 && edge_index(image, source) != expected_edge)
    {
        return None;
    }
    let n = length(data)?;
    let child = |i| usize::try_from(word(data, CHILDREN + 8 * i)?).ok();
    // The left branch returns before the internal allocation at 0x39256f7.
    let first = if height > 0 {
        Some(clone_branch(image, child(0)?, height - 1, source, 0, out)?)
    } else {
        None
    };
    let node = out.len();
    let end = node.checked_add(size)?;
    if end > image.len() {
        return None;
    }
    out.resize(end, 0);
    set_count(out, node, n);
    for (offset, width) in [(0, 64), (KEYS, 8)] {
        let live = offset..offset + n * width;
        out[node + live.start..node + live.end].copy_from_slice(&data[live]);
    }
    let mut total = n;
    if let Some((left, count)) = first {
        link_child(out, node, 0, left);
        total += count;
        for edge in 1..=n {
            let (right, count) =
                clone_branch(image, child(edge)?, height - 1, source, edge, out)?;
            link_child(out, node, edge, right);
            total += count;
        }
    }
    Some((node, total))
}

#[test]
fn snapshot_recounts_live_slots_and_skips_empty_roots() {
    let mut image =
        bulk_from_sorted(&(0..64).map(|i| (i, [0; 64])).collect::<Vec<_>>(), 23).unwrap();
    image[24] = 1;
    let copy = merge_snapshot(&image).unwrap();
    assert_eq!(word(&copy, 24), Some(64));
    consume_order(&copy, |_| {}).unwrap();
    image.pop();
    assert_eq!(merge_snapshot(&image), Err(UpdateError::InvalidImage));
    image[24] = 0;
    assert_eq!(merge_snapshot(&image).unwrap().len(), 40);
}

/// Validated position tree for repeated removals at 0x3903700. Detached
/// allocations remain in the image but cannot be reached from the header.
#[derive(Debug)]
pub struct RemovalTree(Vec<u8>);

impl RemovalTree {
    pub fn new(image: Vec<u8>) -> Result<Self, UpdateError> {
        let mut previous = None;
        let mut valid = true;
        consume_order(&image, |visit| match visit {
            Visit::Row { key, bytes, .. } => {
                valid &= previous.is_none_or(|last| last < key) && bytes[..4] != 2u32.to_le_bytes();
                previous = Some(key);
            }
            Visit::Release { node, size } => {
                let minimum = if word(&image, node + PARENT) == Some(0) {
                    usize::from(size == INTERNAL)
                } else {
                    CAPACITY / 2
                };
                valid &= length(&image[node..]).unwrap() >= minimum;
            }
        })?;
        valid
            .then_some(Self(image))
            .ok_or(UpdateError::InvalidImage)
    }

    pub fn image(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        word(&self.0, 24).unwrap() as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn count(&self, node: usize) -> usize {
        length(&self.0[node..]).unwrap()
    }

    fn child(&self, node: usize, edge: usize) -> usize {
        word(&self.0, node + CHILDREN + edge * 8).unwrap() as usize
    }

    fn rows(&mut self, from: (usize, usize), to: (usize, usize), n: usize) {
        for (base, stride) in [(KEYS, 8), (0, 64)] {
            let src = from.0 + base + from.1 * stride;
            self.0
                .copy_within(src..src + n * stride, to.0 + base + to.1 * stride);
        }
    }

    fn edges(&mut self, from: (usize, usize), to: (usize, usize), n: usize) {
        let src = from.0 + CHILDREN + from.1 * 8;
        let dst = to.0 + CHILDREN + to.1 * 8;
        self.0.copy_within(src..src + n * 8, dst);
        for i in to.1..to.1 + n {
            let child = self.child(to.0, i);
            link_child(&mut self.0, to.0, i, child);
        }
    }

    pub fn remove(&mut self, key: u64) -> Option<[u8; 64]> {
        self.remove_with_release(key, |_, _| {})
    }

    /// Report retired (offset, size) pairs in allocator call order.
    /// The backing image stays intact. The observer must not unwind.
    pub fn remove_with_release(
        &mut self,
        key: u64,
        release: impl FnMut(usize, usize),
    ) -> Option<[u8; 64]> {
        let Entry::Occupied { node, height, slot } = search(&self.0, 8, key)? else {
            return None;
        };
        let old = *self.0[node + slot * 64..].first_chunk().unwrap();
        let (leaf, index) = if height == 0 {
            (node, slot)
        } else {
            // 0x35b8800 takes the predecessor. Replacing before repair
            // lets the ordinary separator moves carry it to its final slot.
            let mut left = self.child(node, slot);
            for _ in 1..height {
                left = self.child(left, self.count(left));
            }
            let last = self.count(left) - 1;
            self.rows((left, last), (node, slot), 1);
            (left, last)
        };
        let new = self.count(leaf) - 1;
        self.rows((leaf, index + 1), (leaf, index), new - index);
        set_count(&mut self.0, leaf, new);
        self.repair(leaf, release);
        let len = self.len() - 1;
        self.0[24..32].copy_from_slice(&len.to_le_bytes());
        Some(old)
    }

    // 0x359e880 chooses the left sibling whenever available. 0x34af540
    // repeats that decision on internal nodes after a separator disappears.
    fn repair(&mut self, mut node: usize, mut release: impl FnMut(usize, usize)) {
        let mut internal = false;
        while self.count(node) < CAPACITY / 2 {
            let parent = word(&self.0, node + PARENT).unwrap() as usize;
            if parent == 0 {
                if internal && self.count(node) == 0 {
                    let root = self.child(node, 0);
                    let height = word(&self.0, 16).unwrap() - 1;
                    self.0[8..16].copy_from_slice(&root.to_le_bytes());
                    self.0[16..24].copy_from_slice(&height.to_le_bytes());
                    self.0[root + PARENT..root + PARENT + 8].fill(0);
                    release(node, INTERNAL); // 0x3903842
                }
                break;
            }
            let edge = edge_index(&self.0, node);
            let pivot = edge.saturating_sub(1);
            let left = self.child(parent, pivot);
            let right = self.child(parent, pivot + 1);
            let (l, r) = (self.count(left), self.count(right));
            let mid = (parent, pivot);
            if l + r < CAPACITY {
                self.rows(mid, (left, l), 1);
                self.rows((right, 0), (left, l + 1), r);
                if internal {
                    self.edges((right, 0), (left, l + 1), r + 1);
                }
                set_count(&mut self.0, left, l + r + 1);
                let n = self.count(parent) - 1;
                self.rows((parent, pivot + 1), mid, n - pivot);
                self.edges((parent, pivot + 2), (parent, pivot + 1), n - pivot);
                set_count(&mut self.0, parent, n);
                // 0x3530082 retires the right sibling before ascending.
                release(right, if internal { INTERNAL } else { CHILDREN });
                node = parent;
                internal = true;
            } else if edge != 0 {
                self.rows((right, 0), (right, 1), r);
                self.rows(mid, (right, 0), 1);
                self.rows((left, l - 1), mid, 1);
                if internal {
                    self.edges((right, 0), (right, 1), r + 1);
                    self.edges((left, l), (right, 0), 1);
                }
                set_count(&mut self.0, left, l - 1);
                set_count(&mut self.0, right, r + 1);
                break;
            } else {
                self.rows(mid, (left, l), 1);
                self.rows((right, 0), mid, 1);
                self.rows((right, 1), (right, 0), r - 1);
                if internal {
                    self.edges((right, 0), (left, l + 1), 1);
                    self.edges((right, 1), (right, 0), r);
                }
                set_count(&mut self.0, left, l + 1);
                set_count(&mut self.0, right, r - 1);
                break;
            }
        }
    }
}

#[test]
fn removing_separator_can_shrink_the_root() {
    let mut image =
        bulk_from_sorted(&(0..12).map(|k| (k, [0; 64])).collect::<Vec<_>>(), 7).unwrap();
    let mut tree = RemovalTree::new(image.clone()).unwrap();
    assert_eq!(tree.remove(12), None);
    assert_eq!(tree.image(), image);
    tree.remove(0).unwrap();
    let root = word(tree.image(), 8).unwrap() as usize;
    let right = tree.child(root, 1);
    let mut retired = Vec::new();
    tree.remove_with_release(6, |node, size| retired.push((node, size)))
        .unwrap();
    assert_eq!(retired, [(right, CHILDREN), (root, INTERNAL)]);
    assert_eq!(word(tree.image(), 16), Some(0));
    assert_eq!(tree.len(), 10);
    assert_eq!(word(tree.image(), 32), Some(7));
    consume_order(tree.image(), |_| {}).unwrap();
    set_count(&mut image, 40, 4);
    image[24] = 10;
    assert!(RemovalTree::new(image).is_err());
}

/// Forward traversal of a repaired source. As at 0x390eca0, ascend
/// exhausted edges to the next separator, then descend its right subtree.
pub struct SourceCursor {
    tree: RemovalTree,
    node: usize,
    slot: usize,
    height: usize,
}

impl RemovalTree {
    pub fn into_cursor(self) -> SourceCursor {
        SourceCursor {
            node: word(&self.0, 8).unwrap() as usize,
            height: word(&self.0, 16).unwrap() as usize,
            slot: 0,
            tree: self,
        }
    }
}

impl Iterator for SourceCursor {
    type Item = (u64, [u8; 64]);

    fn next(&mut self) -> Option<Self::Item> {
        self.next_with_release(|_, _| {})
    }
}

impl SourceCursor {
    /// A final call after the last row releases the remaining right spine.
    pub fn next_with_release(
        &mut self,
        mut release: impl FnMut(usize, usize),
    ) -> Option<(u64, [u8; 64])> {
        if self.node == 0 {
            return None;
        }
        while self.height != 0 {
            self.node = self.tree.child(self.node, self.slot);
            self.slot = 0;
            self.height -= 1;
        }
        let image = self.tree.image();
        while self.slot == self.tree.count(self.node) {
            let child = self.node;
            self.node = word(image, child + PARENT).unwrap() as usize;
            if self.node != 0 {
                self.slot = edge_index(image, child);
            }
            release(child, if self.height == 0 { CHILDREN } else { INTERNAL });
            if self.node == 0 {
                return None;
            }
            self.height += 1;
        }
        let key = word(image, self.node + KEYS + 8 * self.slot).unwrap();
        let row = *image[self.node + 64 * self.slot..].first_chunk().unwrap();
        self.slot += 1;
        Some((key, row))
    }
}

#[cfg(test)]
#[test]
fn split_rejects_corrupted_sibling_backlink_before_mutation() {
    let mut image = vec![0; 32];
    for key in 0..88 {
        upsert_growing(&mut image, 8, key, [0; 64]).unwrap();
    }
    let root = word(&image, 8).unwrap() as usize;
    // Corrupt sibling slot 7 of the full root to self-reference `root`.
    let slot = root + CHILDREN + 7 * 8;
    image[slot..slot + 8].copy_from_slice(&(root as u64).to_le_bytes());
    let before = image.clone();
    assert_eq!(
        upsert_growing(&mut image, 8, 88, [0; 64]),
        Err(UpdateError::InvalidImage)
    );
    assert_eq!(image, before);
}

#[cfg(test)]
#[test]
fn merge_snapshot_rejects_aliased_children_and_corrupted_backlinks() {
    let rows: Vec<_> = (0..12).map(|k| (k, [0; 64])).collect();
    let image = bulk_from_sorted(&rows, 0).unwrap();
    let root = word(&image, 8).unwrap() as usize;
    let left = word(&image, root + CHILDREN).unwrap() as usize;

    // Duplicate child edge: root.CHILDREN[1] aliases root.CHILDREN[0] (whose EDGE is 0, not 1).
    let mut dag = image.clone();
    let slot1 = root + CHILDREN + 8;
    dag[slot1..slot1 + 8].copy_from_slice(&(left as u64).to_le_bytes());
    assert_eq!(consume_order(&dag, |_| {}), Err(UpdateError::InvalidImage));
    assert_eq!(merge_snapshot(&dag), Err(UpdateError::InvalidImage));

    // Corrupted root parent pointer.
    let mut bad_root_parent = image.clone();
    bad_root_parent[root + PARENT..root + PARENT + 8].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(merge_snapshot(&bad_root_parent), Err(UpdateError::InvalidImage));

    // Corrupted child parent pointer.
    let mut bad_child_parent = image;
    bad_child_parent[left + PARENT..left + PARENT + 8].copy_from_slice(&99u64.to_le_bytes());
    assert_eq!(merge_snapshot(&bad_child_parent), Err(UpdateError::InvalidImage));
}
