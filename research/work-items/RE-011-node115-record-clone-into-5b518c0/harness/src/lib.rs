//! Node #115 `[Record]::clone_into(&mut Vec<Record>)` at 0x5b518c0.
//! Field names and types are inferred from layout and access widths.
#![forbid(unsafe_code)]

/// 72-byte payload with one trailing padding byte at 0x47.
#[derive(Clone, Debug, PartialEq)]
pub struct Details {
    pub flag: bool,
    pub amount: u64,
    pub first: Option<u64>,
    pub second: Option<u64>,
    pub third: Option<u64>,
    pub words: [u32; 3],
    pub small: Option<u8>,
}

/// 96-byte record: payload at 0, 20-byte key at 0x48.
#[derive(Debug, PartialEq)]
pub struct Record {
    pub key: [u8; 20],
    pub details: Details,
}

impl Clone for Record {
    #[inline]
    fn clone(&self) -> Self {
        Record { key: self.key, details: self.details.clone() }
    }

    /// Assigns field by field, so existing elements are updated in place.
    #[inline]
    fn clone_from(&mut self, source: &Self) {
        self.key = source.key;
        self.details = source.details.clone();
    }
}

/// Overwrites `target` with clones of `source`, reusing its allocation.
#[inline(never)]
pub fn clone_records_into(source: &[Record], target: &mut Vec<Record>) {
    source.clone_into(target)
}

/// A second element layout keeps the shared reserve helper generic over
/// alignment and element size, as in the node (ecx = 8, r8d = 0x60).
#[inline(never)]
pub fn reserve_samples(samples: &mut Vec<[u16; 7]>, additional: usize) {
    samples.reserve(additional)
}
