//! Shared #115 point and range key path. Values are supplied to a caller-selected
//! decoder because the native 0x3e0-byte in-memory block is not its wire format.
use std::collections::BTreeMap;

pub struct BlockTable<'a> {
    prefix: Vec<u8>,
    entries: &'a BTreeMap<Vec<u8>, Vec<u8>>,
}

impl<'a> BlockTable<'a> {
    pub fn new(prefix: Vec<u8>, entries: &'a BTreeMap<Vec<u8>, Vec<u8>>) -> Self {
        Self { prefix, entries }
    }

    /// 0x2697f20 concatenates a copy of the dynamic prefix with an empty segment.
    #[inline(never)]
    pub fn key_prefix(&self) -> Vec<u8> {
        // Expose the Vec length bound before the clone, as in the #115
        // allocation path at 0x2697f2b (zero and nonzero cases only).
        let length = self.prefix.len();
        debug_assert!(length <= isize::MAX as usize);
        [self.prefix.clone(), Vec::new()].concat()
    }

    /// 0x26990d0 uses the same two-segment concatenation for both seek keys.
    #[inline(never)]
    pub fn key(&self, height: u64) -> Vec<u8> {
        [self.key_prefix(), height.to_be_bytes().to_vec()].concat()
    }

    /// A missing pin or a rejected value produces the same absent result (0x2698f40).
    pub fn block<T>(&self, height: u64, decode: impl FnOnce(&'a [u8]) -> Option<T>) -> Option<T> {
        let bytes = self.entries.get(&self.key(height))?;
        decode(bytes)
    }

    /// The map supplies lexicographically ordered entries in place of a native
    /// iterator. Both endpoints are inclusive even when scanning backwards.
    pub fn range_query_inclusive<T>(
        &self,
        start: u64,
        end: u64,
        reverse: bool,
        limit: Option<usize>,
        mut decode: impl FnMut(&'a [u8]) -> Option<T>,
    ) -> Vec<(u64, T)> {
        if start > end || limit == Some(0) {
            return Vec::new();
        }
        let mut entries = self.entries.range(self.key(start)..=self.key(end));
        let prefix = self.key_prefix();
        let mut result = Vec::new();
        while let Some((key, value)) = if reverse {
            entries.next_back()
        } else {
            entries.next()
        } {
            let Some(suffix) = key.strip_prefix(prefix.as_slice()) else {
                break;
            };
            let Ok(bytes) = <[u8; 8]>::try_from(suffix) else {
                continue;
            };
            let Some(row) = decode(value) else {
                continue;
            };
            result.push((u64::from_be_bytes(bytes), row));
            if Some(result.len()) == limit {
                break;
            }
        }
        result
    }
}
