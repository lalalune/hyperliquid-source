//! One payload per owner out of a table of tables. All names are inferred.
use base::l1_map::L1Map;

pub type Key = [u8; 20];
pub type Payload = [u32; 3];
pub type Table = L1Map<(), (L1Map<Key, Payload>, [u64; 4])>;

/// 64 bytes with the owner in front; the inner table is at +0x18.
pub struct Row {
    pub table: Table,
    pub tail: u64,
}

/// 0x5ba4680: the owners that have a payload for `key`. Its search is 0x53d78c0.
#[inline(never)]
pub fn latest_of<'a>(rows: &'a L1Map<Key, Row>, key: &Key) -> Vec<(Key, &'a Payload)> {
    rows.iter()
        .filter_map(|(owner, row)| {
            let payload = row.table.get(&())?.0.get(key)?;
            Some((*owner, payload))
        })
        .collect()
}

/// Not compared: a second user of the map iterator.
#[inline(never)]
pub fn owners(rows: &L1Map<Key, Row>) -> u64 {
    rows.iter().fold(0, |sum, (key, row)| sum ^ key[0] as u64 ^ row.tail)
}
