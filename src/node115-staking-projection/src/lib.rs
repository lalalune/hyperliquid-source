//! Selected node #115 staking projection: ring and tree reduction.
//! Node address resolution and allocation are caller-supplied boundaries.
#![no_std]
#![forbid(unsafe_code)]

pub mod profile_build;
pub mod profile_insert;
pub mod profiles;

/// The yielded row's first 24 bytes have no assigned meaning here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedRow {
    pub opaque: [u8; 24],
    pub value: u64,
}

impl NestedRow {
    /// Decode the native little-endian 32-byte row; the first 24 bytes stay opaque.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let mut opaque = [0; 24];
        opaque.copy_from_slice(&bytes[..24]);
        let mut value = [0; 8];
        value.copy_from_slice(&bytes[24..]);
        Self {
            opaque,
            value: u64::from_le_bytes(value),
        }
    }
}

/// Logical record handed to the caller's append helper. Metadata identities
/// are deliberately opaque: neither is proven to be an address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectedRow {
    pub total: u64,
    pub first: [u8; 20],
    pub second: [u8; 20],
}

impl ProjectedRow {
    /// Encode the observed 48-byte local handoff in little-endian order.
    pub fn to_bytes(self) -> [u8; 48] {
        let mut out = [0; 48];
        out[..8].copy_from_slice(&self.total.to_le_bytes());
        out[8..28].copy_from_slice(&self.first);
        out[28..48].copy_from_slice(&self.second);
        out
    }
}

/// Reduce valid iterator yields. Addition saturates independently at each step.
pub fn reduce(rows: impl IntoIterator<Item = NestedRow>) -> u64 {
    rows.into_iter()
        .fold(0u64, |sum, row| sum.saturating_add(row.value))
}

pub fn project(
    rows: impl IntoIterator<Item = NestedRow>,
    first: [u8; 20],
    second: [u8; 20],
) -> ProjectedRow {
    ProjectedRow {
        total: reduce(rows),
        first,
        second,
    }
}

/// Project the non-tree case at #115 VA 0x36c7e00. Each slot is a native row.
/// The caller ignores the head for an empty ring and subtracts capacity
/// at most once otherwise. Reject unsupported extents before indexing.
pub fn project_ring(
    slots: &[[u8; 32]],
    head: usize,
    len: usize,
    first: [u8; 20],
    second: [u8; 20],
) -> Option<ProjectedRow> {
    let capacity = slots.len();
    if len > capacity {
        return None;
    }
    let start = if len == 0 {
        0
    } else {
        head.checked_sub(capacity).unwrap_or(head)
    };
    if len != 0 && start >= capacity {
        return None;
    }
    let (prefix, suffix) = slots.split_at(start);
    let count = len.min(suffix.len());
    let rows = suffix[..count]
        .iter()
        .chain(&prefix[..len - count])
        .copied()
        .map(NestedRow::from_bytes);
    Some(project(rows, first, second))
}

/// Project a nested descriptor (the 72 bytes at the outer
/// yield's value pointer). Resolve a ring allocation or each tree node to its native
/// little-endian bytes. Requires a consistent tree with parent links.
/// Missing storage and unsupported layouts return None, not target panics.
pub fn project_descriptor<'a>(
    descriptor: &[u8; 72],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
) -> Option<ProjectedRow> {
    let first = descriptor[32..52].try_into().ok()?;
    let second = descriptor[52..72].try_into().ok()?;
    let capacity = word(descriptor, 0)?;
    if capacity != 1 << 63 {
        let len = usize::try_from(word(descriptor, 24)?).ok()?;
        if len == 0 {
            return project_ring(&[], 0, 0, first, second);
        }
        let size = usize::try_from(capacity).ok()?.checked_mul(32)?;
        let data = storage(&resolve, word(descriptor, 8)?)?.get(..size)?;
        let head = usize::try_from(word(descriptor, 16)?).ok()?;
        return project_ring(data.as_chunks::<32>().0, head, len, first, second);
    }
    let mut total = 0u64;
    walk_tree::<8>(descriptor, &resolve, WEIGHTS, |_, _, value| {
        total = total.saturating_add(u64::from_le_bytes(*value));
        Some(())
    })?;
    Some(ProjectedRow {
        total,
        first,
        second,
    })
}

fn word(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}
fn short(bytes: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?) as usize)
}

fn storage<'a>(resolve: &impl Fn(u64) -> Option<&'a [u8]>, address: u64) -> Option<&'a [u8]> {
    if address == 0 {
        None
    } else {
        resolve(address)
    }
}

struct Layout {
    parent: usize,
    values: usize,
    edge: usize,
    children: usize,
}
const WEIGHTS: Layout = Layout {
    parent: 0,
    values: 8,
    edge: 0x13c,
    children: 0x140,
};
const MEMBERS: Layout = Layout {
    parent: 0x160,
    values: 0x168,
    edge: 0x480,
    children: 0x488,
};

fn walk_tree<'a, const N: usize>(
    descriptor: &[u8],
    resolve: &impl Fn(u64) -> Option<&'a [u8]>,
    layout: Layout,
    mut visit: impl FnMut(&[u8], usize, &[u8; N]) -> Option<()>,
) -> Option<()> {
    let node = |address| storage(resolve, address);
    let root = word(descriptor, 8)?;
    let height = word(descriptor, 16)?;
    let count = if root == 0 { 0 } else { word(descriptor, 24)? };
    if count == 0 {
        return Some(());
    }
    if height > 63 || word(node(root)?, layout.parent)? != 0 {
        return None;
    }

    let mut current = root;
    let mut depth = height;
    let mut index = 0;
    for _ in 0..count {
        // Initially descend at edge zero. After yielding an internal
        // separator, descend at its right edge, then follow left edges.
        while depth > 0 {
            let cur_bytes = node(current)?;
            let len = short(cur_bytes, layout.edge + 2)?;
            if len > 11 || index > len {
                return None;
            }
            let child = word(cur_bytes, layout.children + index * 8)?;
            let child_bytes = node(child)?;
            if word(child_bytes, layout.parent)? != current
                || short(child_bytes, layout.edge)? != index
            {
                return None;
            }
            current = child;
            depth -= 1;
            index = 0;
        }
        let mut bytes = node(current)?;
        loop {
            let len = short(bytes, layout.edge + 2)?;
            if len > 11 || index > len {
                return None;
            }
            if index < len {
                break;
            }
            if depth == height {
                return None;
            }
            index = short(bytes, layout.edge)?;
            current = word(bytes, layout.parent)?;
            bytes = node(current)?;
            depth += 1;
        }
        let start = layout.values + index * N;
        visit(bytes, index, bytes.get(start..start + N)?.try_into().ok()?)?;
        index += 1;
    }
    Some(())
}

/// Visit the append inputs of #115 0x36c7b30 in order, given a successful
/// epoch lookup. Requires well-formed native trees with consistent links.
/// Returning None from the sink stops immediately. Previous calls stand.
pub fn project_members<'a>(
    epoch: &[u8; 48],
    resolve: impl Fn(u64) -> Option<&'a [u8]>,
    mut append: impl FnMut(ProjectedRow) -> Option<()>,
) -> Option<()> {
    let mut visit = |value: &[u8; 72]| append(project_descriptor(value, &resolve)?);
    let cap = word(epoch, 0)?;
    if cap == 1 << 63 {
        return walk_tree(epoch, &resolve, MEMBERS, |_, _, value| visit(value));
    }
    let len = usize::try_from(word(epoch, 24)?).ok()?;
    if len == 0 {
        return Some(());
    }
    let cap = usize::try_from(cap).ok()?;
    let head = usize::try_from(word(epoch, 16)?).ok()?;
    let start = head.checked_sub(cap).unwrap_or(head);
    if start >= cap || len > cap {
        return None;
    }
    let data = storage(&resolve, word(epoch, 8)?)?.get(..cap.checked_mul(104)?)?;
    let (prefix, suffix) = data.as_chunks::<104>().0.split_at(start);
    for slot in suffix.iter().chain(prefix).take(len) {
        visit(slot[32..].try_into().ok()?)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(value: u64) -> NestedRow {
        NestedRow {
            opaque: [0xa5; 24],
            value,
        }
    }
    #[test]
    fn empty_and_duplicate() {
        assert_eq!(reduce([]), 0);
        assert_eq!(reduce([row(7), row(7), row(0)]), 14);
    }
    #[test]
    fn saturates_without_wrapping() {
        assert_eq!(reduce([row(u64::MAX - 1), row(1)]), u64::MAX);
        assert_eq!(reduce([row(u64::MAX - 1), row(2), row(4)]), u64::MAX);
    }
    #[test]
    fn projection_keeps_distinct_metadata() {
        let p = project([row(4), row(9)], [0x12; 20], [0x34; 20]);
        assert_eq!(
            p,
            ProjectedRow {
                total: 13,
                first: [0x12; 20],
                second: [0x34; 20]
            }
        );
    }
    #[test]
    fn physical_row_and_record_offsets() {
        let mut raw = [0x5a; 32];
        raw[24..].copy_from_slice(&0x0102030405060708u64.to_le_bytes());
        let output = project([NestedRow::from_bytes(raw)], [0x21; 20], [0x43; 20]).to_bytes();
        assert_eq!(&output[..8], &raw[24..]);
        assert_eq!(&output[8..28], &[0x21; 20]);
        assert_eq!(&output[28..], &[0x43; 20]);
    }
    #[test]
    fn reduction_matches_wide_oracle_for_boundaries() {
        let values = [0, 1, 2, u64::MAX / 2, u64::MAX - 1, u64::MAX];
        for a in values {
            for b in values {
                for c in values {
                    let expected = (a as u128 + b as u128 + c as u128).min(u64::MAX as u128) as u64;
                    assert_eq!(reduce([row(a), row(b), row(c)]), expected);
                }
            }
        }
    }
}
