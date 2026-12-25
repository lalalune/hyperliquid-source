//! BLAKE3 over byte strings and over lists of digests. MIT.
use std::fmt::{self, Debug, Formatter};
use std::hint::black_box;

/// A digest. The node prints a list of them through 0x4234460; the text of one is left out here.
#[derive(Clone, Copy)]
pub struct Hash(pub [u8; 32]);

impl Debug for Hash {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        black_box((self, f));
        Ok(())
    }
}

pub fn blake3(bytes: &[u8]) -> Hash {
    let mut hasher = ::blake3::Hasher::new();
    hasher.update(bytes);
    Hash(hasher.finalize().into())
}

pub fn update_all(hasher: &mut ::blake3::Hasher, parts: &[Hash]) {
    for part in parts {
        let part = *part;
        hasher.update(&part.0);
    }
}
