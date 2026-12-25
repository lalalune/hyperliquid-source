//! Node #115 0x3bf4430. Only aligned words read on the lookup path are named.
//! Slices represent valid unique-key maps in bucket order. Linear lookup keeps
//! hashing and the map allocation outside this reconstruction.

#[derive(Debug, PartialEq, Eq)]
pub struct CollectionKeys {
    pub users: [[u8; 20]; 2],
    pub tokens: [usize; 2],
}

/// At 0x3bf467e both users and both token words reach the collector.
/// A single record may satisfy both lookups in the second map.
pub fn collection_keys(
    links: &[[u64; 15]],
    records: &[[u64; 20]],
    key: u64,
    other: u64,
) -> Result<CollectionKeys, u8> {
    let linked = links.iter().find(|row| row[14] == key).ok_or(0x18u8)?[6];
    let token = |id| {
        records
            .iter()
            .find(|row| row[19] == id)
            .map(|row| row[3] as usize)
            .ok_or(4u8)
    };
    let tokens = [token(linked)?, token(other)?];
    Ok(CollectionKeys {
        users: tokens.map(|word| super::caller_inputs::tagged_user(b'2', word as u64)),
        tokens,
    })
}

/// Ring variant of the 0x3bf4430 caller. The collector supplies initialized
/// 40-byte rows in iteration order. On guard failure the ring is dropped.
/// The success payload from the guard is not substituted for the rows.
pub fn guarded_ring(
    links: &[[u64; 15]],
    records: &[[u64; 20]],
    key: u64,
    other: u64,
    collect: impl FnOnce(&CollectionKeys) -> std::collections::VecDeque<[u64; 5]>,
    report: impl FnMut(u32),
    guard: impl FnOnce(&[u8; 20], usize, u64) -> Result<u64, u8>,
) -> Result<std::collections::VecDeque<[u64; 5]>, u8> {
    let keys = collection_keys(links, records, key, other)?;
    let rows = collect(&keys);
    let token = keys.tokens[1];
    let (_, wei) =
        super::caller_inputs::entry_request(token, rows.iter().map(|row| row[4]), report);
    guard(&keys.users[1], token, wei)?;
    Ok(rows)
}

/// Layout representatives for the non-ring collection returned at 0x3bf4683.
/// The first value word is opaque. Ordering is supplied by the input map.
pub type TreeRows = std::collections::BTreeMap<[u8; 20], [u64; 2]>;

/// The iterator at 0x37c2ef0 borrows the tree. Only a failed guard consumes
/// the collection locally (0x3bf4869), even if it has no entries.
pub fn guarded_tree(
    links: &[[u64; 15]],
    records: &[[u64; 20]],
    key: u64,
    other: u64,
    collect: impl FnOnce(&CollectionKeys) -> TreeRows,
    report: impl FnMut(u32),
    guard: impl FnOnce(&[u8; 20], usize, u64) -> Result<u64, u8>,
) -> Result<TreeRows, u8> {
    let keys = collection_keys(links, records, key, other)?;
    let tree = collect(&keys);
    let token = keys.tokens[1];
    let amounts = tree.iter().map(|(_, value)| value[1]);
    let (_, total) = super::caller_inputs::entry_request(token, amounts, report);
    guard(&keys.users[1], token, total)?;
    Ok(tree)
}
