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
