//! Logical recovery of #115 storage read `0x3d48700..0x3d4882d`.
//!
//! The backend consumes the encoded key; a present owned value lives through
//! decoding and is dropped on success, decode failure, or unwind. Backend and
//! decoder implementations remain caller-supplied boundaries. Native allocation,
//! result layout, error formatting and machine-code identity are not reproduced.

use node115_storage_key_builder::build_storage_key;

/// Distinct errors preserved before the higher-level reader folds them to zero.
#[derive(Debug, PartialEq, Eq)]
pub enum StorageKeyReadError<B, D> {
    /// Native outer tag 2, inner tag 3.
    Backend(B),
    /// Native outer tag 2; the decoder supplies inner tag 4.
    Decode(D),
}

/// Read a dynamically prefixed address/slot key, returning native tag 0 as
/// `None` and tag 1 as `Some`. No block selection or account precondition is
/// performed here: those belong to the caller at `0x43c89a0`.
///
/// `read` owns the key, matching the backend's consuming boundary. `decode`
/// borrows the returned value, which is released before this function returns.
/// The native redundant concatenation with an empty suffix is omitted; key
/// contents are unchanged, but allocation and failure timing differ.
pub fn read_storage_key<V, B, D>(
    prefix: &[u8],
    address: &[u8; 20],
    slot: [u64; 4],
    read: impl FnOnce(Vec<u8>) -> Result<Option<V>, B>,
    decode: impl FnOnce(&[u8]) -> Result<[u64; 4], D>,
) -> Result<Option<[u64; 4]>, StorageKeyReadError<B, D>>
where
    V: AsRef<[u8]>,
{
    let key = build_storage_key(prefix, address, slot);
    let value = read(key).map_err(StorageKeyReadError::Backend)?;
    match value {
        None => Ok(None),
        Some(value) => decode(value.as_ref())
            .map(Some)
            .map_err(StorageKeyReadError::Decode),
    }
}
