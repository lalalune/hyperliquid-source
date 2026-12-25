//! Spot collection from producer rows through the guard at 0x3bf4837.
use crate::caller_inputs::entry_request;
use crate::collector::{retain_last, Row};
use crate::selection::{collection_keys, CollectionKeys, TreeRows};
use std::collections::VecDeque;

#[derive(Debug, PartialEq, Eq)]
pub enum Storage {
    Ring(VecDeque<Row>),
    Tree(TreeRows),
}

/// Stable byte order models the sort in 0x3c6ddd0. Input order here is
/// the producer's output order, before sorting and duplicate elimination.
pub fn pack(mut rows: Vec<Row>) -> Storage {
    rows.sort_by_key(|row| row.key);
    retain_last(&mut rows);
    if rows.len() <= 64 {
        let mut ring = VecDeque::from(rows);
        ring.shrink_to_fit();
        Storage::Ring(ring)
    } else {
        Storage::Tree(rows.into_iter().map(|row| (row.key, row.value)).collect())
    }
}

/// Both branches consume the same guard inputs. Errors discard the owned
/// result while successful guards leave the retained rows intact.
pub fn guarded(
    links: &[[u64; 15]],
    records: &[[u64; 20]],
    key: u64,
    other: u64,
    produce: impl FnOnce(&CollectionKeys) -> Vec<Row>,
    report: impl FnMut(u32),
    guard: impl FnOnce(&[u8; 20], usize, u64) -> Result<u64, u8>,
) -> Result<Storage, u8> {
    let keys = collection_keys(links, records, key, other)?;
    let result = pack(produce(&keys));
    let token = keys.tokens[1];
    let (_, wei) = match &result {
        Storage::Ring(rows) => entry_request(token, rows.iter().map(|r| r.value[1]), report),
        Storage::Tree(rows) => entry_request(token, rows.values().map(|v| v[1]), report),
    };
    guard(&keys.users[1], token, wei)?;
    Ok(result)
}
