//! Small cross-crate boundary for an unkeyed incremental digest of the serialized bytes.
#![forbid(unsafe_code)]

pub fn hash_bytes(bytes: &[u8]) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(bytes);
    h.finalize()
}
