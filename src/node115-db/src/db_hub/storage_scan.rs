//! Logical rows passed to the #115 EVM storage checkpoint rebuild.

/// The three initialized fields of the native 88-byte batch row. Slot and
/// value limbs are least-significant first. The four padding bytes are omitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageRebuildRow {
    pub slot: [u64; 4],
    pub address: [u8; 20],
    pub value: [u64; 4],
}

/// Start at the first row returned by seeking to the supplied prefix in
/// bytewise key order. Leaving the prefix ends this scan. A malformed row
/// within the prefix is skipped and the iterator continues to its successor.
pub fn storage_rebuild_rows<'a>(
    prefix: &'a [u8],
    rows: impl IntoIterator<Item = (&'a [u8], &'a [u8])> + 'a,
) -> impl Iterator<Item = StorageRebuildRow> + 'a {
    rows.into_iter()
        .take_while(move |(key, _)| key.starts_with(prefix))
        .filter_map(move |(key, value)| {
            let suffix: &[u8; 52] = key[prefix.len()..].try_into().ok()?;
            let slot = core::array::from_fn(|i| {
                let start = 20 + 8 * (3 - i);
                u64::from_be_bytes(suffix[start..start + 8].try_into().unwrap())
            });
            Some(StorageRebuildRow {
                address: suffix[..20].try_into().unwrap(),
                slot,
                value: node115_storage_value_decode::decode(value).ok()?.limbs,
            })
        })
        .fuse()
}
