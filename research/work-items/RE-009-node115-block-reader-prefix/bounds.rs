#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../../src/node115-db/src/block_reader/table.rs"]
mod table;
use std::collections::BTreeMap;
use table::BlockTable;

/// The inclusive range scan builds two owned keys with the same prefix.
pub fn endpoints(prefix: Vec<u8>, start: u64, end: u64) -> (Vec<u8>, Vec<u8>) {
    let entries = BTreeMap::new();
    let table = BlockTable::new(prefix, &entries);
    (table.key(start), table.key(end))
}
