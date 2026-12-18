//! Independent storage projection of #115 0x4c5f53c..0x4c5fc41.
//! Addresses are opaque IDs. Allocation and upward propagation belong to callers.
use std::collections::BTreeMap;
pub type Image = [u8; 552];
pub type Child = [u8; 456];
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Count,
    Order,
    Position,
    Child,
    Address,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Promotion {
    pub key: u64,
    pub digest: [u8; 32],
    pub right: Image,
}
fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn put(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn count(b: &Image) -> usize {
    u16::from_le_bytes(b[450..452].try_into().unwrap()) as usize
}
fn set_count(b: &mut Image, n: usize) {
    b[450..452].copy_from_slice(&(n as u16).to_le_bytes());
}
fn reparent(b: &Image, id: u64, start: usize, children: &mut BTreeMap<u64, Child>) {
    for i in start..=count(b) {
        let child = children.get_mut(&word(b, 456 + 8 * i)).unwrap();
        put(child, 352, id);
        child[448..450].copy_from_slice(&(i as u16).to_le_bytes());
    }
}
fn insert(b: &mut Image, i: usize, key: u64, digest: [u8; 32], child: u64) {
    let n = count(b);
    b.copy_within(360 + 8 * i..360 + 8 * n, 360 + 8 * (i + 1));
    b.copy_within(32 * i..32 * n, 32 * (i + 1));
    b.copy_within(456 + 8 * (i + 1)..456 + 8 * (n + 1), 456 + 8 * (i + 2));
    put(b, 360 + 8 * i, key);
    b[32 * i..32 * (i + 1)].copy_from_slice(&digest);
    put(b, 456 + 8 * (i + 1), child);
    set_count(b, n + 1);
}
/// Insert an already promoted separator and its right child into one parent.
///
/// Valid inputs have unique nonzero child IDs, all child images present, ordered
/// keys and a vacant separator position. Rejection is atomic and is an adapter
/// policy, not a recovered target error ABI. Unused new-right bytes are zeroed;
/// target allocation leaves those bytes unspecified. Existing inactive bytes
/// remain intact. Child payload/count bytes are never changed.
///
/// Returns the old pivot and a right parent on overflow; the caller must install
/// it at the next level. This does not implement root growth or allocator ABI.
pub fn insert_separator(
    left: &mut Image,
    left_id: u64,
    right_id: u64,
    i: usize,
    key: u64,
    digest: [u8; 32],
    new_child: u64,
    children: &mut BTreeMap<u64, Child>,
) -> Result<Option<Promotion>, Error> {
    let n = count(left);
    if n > 11 {
        return Err(Error::Count);
    }
    if left_id == 0 || right_id == 0 || left_id == right_id {
        return Err(Error::Address);
    }
    if (1..n).any(|j| word(left, 360 + 8 * (j - 1)) >= word(left, 360 + 8 * j)) {
        return Err(Error::Order);
    }
    if i > n
        || (i > 0 && word(left, 360 + 8 * (i - 1)) >= key)
        || (i < n && key >= word(left, 360 + 8 * i))
    {
        return Err(Error::Position);
    }
    let mut ids = std::collections::BTreeSet::new();
    for id in (0..=n).map(|j| word(left, 456 + 8 * j)).chain([new_child]) {
        if id == 0
            || id == left_id
            || id == right_id
            || !ids.insert(id)
            || !children.contains_key(&id)
        {
            return Err(Error::Child);
        }
    }
    if n < 11 {
        insert(left, i, key, digest, new_child);
        reparent(left, left_id, i + 1, children);
        return Ok(None);
    }
    // Pivot is selected from the OLD full node, before inserting the separator.
    let pivot = match i {
        0..=4 => 4,
        5..=6 => 5,
        _ => 6,
    };
    let promoted_key = word(left, 360 + 8 * pivot);
    let promoted_digest = left[32 * pivot..32 * (pivot + 1)].try_into().unwrap();
    let mut right = [0; 552];
    let moved = n - pivot - 1;
    right[..32 * moved].copy_from_slice(&left[32 * (pivot + 1)..32 * n]);
    right[360..360 + 8 * moved].copy_from_slice(&left[360 + 8 * (pivot + 1)..360 + 8 * n]);
    right[456..456 + 8 * (moved + 1)]
        .copy_from_slice(&left[456 + 8 * (pivot + 1)..456 + 8 * (n + 1)]);
    set_count(&mut right, moved);
    set_count(left, pivot);
    reparent(&right, right_id, 0, children);
    if i <= pivot {
        insert(left, i, key, digest, new_child);
        reparent(left, left_id, i + 1, children);
    } else {
        let j = i - pivot - 1;
        insert(&mut right, j, key, digest, new_child);
        reparent(&right, right_id, j + 1, children);
    }
    Ok(Some(Promotion {
        key: promoted_key,
        digest: promoted_digest,
        right,
    }))
}
