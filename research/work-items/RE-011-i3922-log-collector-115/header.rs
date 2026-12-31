//! Offline boundary for the block hash. No header hashing in this probe.
#![forbid(unsafe_code)]

#[inline(never)]
pub fn supplied(hash: &[u8; 32]) -> [u8; 32] {
    *hash
}
