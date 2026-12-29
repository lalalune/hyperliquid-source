#![crate_type = "lib"]

use std::hash::{BuildHasher, Hasher, RandomState};
use std::num::NonZeroUsize;

#[cfg(test)]
mod tests;

#[repr(C)]
pub struct State {
    pub mode: u32,
    pub keys: RandomState,
}

// On the pinned ABI the zero niche of the first word selects Code.
// Both payloads start at +8. No meaning beyond presence is assumed
// for the nonzero word.
pub enum Key<'a> {
    Code(u8),
    Bytes(NonZeroUsize, &'a [u8]),
}

struct Fnv(u64);

impl Hasher for Fnv {
    fn write(&mut self, bytes: &[u8]) {
        let mut hash = self.0;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        self.0 = hash;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

fn compute(mut hasher: impl Hasher, key: &Key<'_>) -> u64 {
    hasher.write_usize(usize::from(matches!(key, Key::Bytes(..))));
    match key {
        Key::Code(code) => hasher.write_usize(usize::from(*code)),
        Key::Bytes(_, bytes) => hasher.write(bytes),
    }
    hasher.finish()
}

#[no_mangle]
pub fn target_fn(state: &State, key: &Key<'_>) -> usize {
    let hash = if state.mode == 2 {
        compute(state.keys.build_hasher(), key)
    } else {
        compute(Fnv(0xcbf29ce484222325), key)
    };
    hash as usize & 0x7fff
}
