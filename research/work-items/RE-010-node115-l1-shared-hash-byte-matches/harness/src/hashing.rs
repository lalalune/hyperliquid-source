//! Named-MessagePack digests of `l1/src/utils.rs` (lines 19 and 28 in node #115).
use serde::Serialize;
use tiny_keccak::{Hasher, Keccak};

#[inline]
fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut digest = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes);
    hasher.finalize(&mut digest);
    digest
}

/// Keccak-256 of the named MessagePack encoding of `value`.
#[inline(never)]
pub fn rmp_keccak256<T: Serialize>(value: &T) -> [u8; 32] {
    keccak256(&rmp_serde::to_vec_named(value).unwrap())
}

mod digest {
    /// Not marked inline. ThinLTO inlines it whole, leaving one cleanup pad.
    pub fn blake3(bytes: &[u8]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(bytes);
        hasher.finalize()
    }
}

/// BLAKE3 of the named MessagePack encoding of `value`.
#[inline(never)]
pub fn rmp_blake3<T: Serialize>(value: &T) -> blake3::Hash {
    digest::blake3(&rmp_serde::to_vec_named(value).unwrap())
}
