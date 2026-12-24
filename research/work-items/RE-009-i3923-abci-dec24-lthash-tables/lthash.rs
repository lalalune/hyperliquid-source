//! The LtHash value. A crate of its own: its hasher cleanup is optimized before the table code inlines it,
//! which is what removes the dead `ArrayVec::clear` store from the constructors' unwind path.

/// 1024 wrapping 16-bit lanes and two row counters.
#[repr(C)]
#[derive(Clone)]
pub struct LtHash {
    lanes: [u8; 2048],
    rows: u64,
    bytes: u64,
}

impl LtHash {
    pub fn zero() -> Self {
        LtHash { lanes: [0; 2048], rows: 0, bytes: 0 }
    }

    #[inline]
    /// 32-byte checksum of the lanes. The counters are not hashed.
    pub fn checksum(&self) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.lanes);
        hasher.finalize()
    }
}
