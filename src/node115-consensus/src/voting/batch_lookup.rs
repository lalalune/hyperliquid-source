//! Vote batch descriptors at 0x2e1f740. Only the backing identifier is
//! interpreted. The caller resolves its +32 size on the charging pass.
use std::collections::{BTreeMap, VecDeque};

pub type BatchHash = [u8; 32];

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BatchValue {
    pub opaque: [u64; 7],
    pub backing: u64,
    pub auxiliary: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PrimaryValue {
    pub prefix: [u64; 2],
    pub batch: BatchValue,
}

/// Read-only projection of each L1 map. Ring keys must be sorted and unique.
pub enum BatchMap<T> {
    Ring(VecDeque<(BatchHash, T)>),
    Tree(BTreeMap<BatchHash, T>),
}

/// Relative to the argument at state+0xb8. This prefix spans unrelated
/// fields and is retained only to establish the two descriptor offsets.
#[repr(C)]
pub struct BatchStore {
    pub prefix: [u64; 57],
    pub primary: BatchMap<PrimaryValue>,
    pub fallback: BatchMap<BatchValue>,
}

const _: () = {
    assert!(std::mem::offset_of!(BatchStore, primary) == 0x1c8);
    assert!(std::mem::offset_of!(BatchStore, fallback) == 0x1e8);
    assert!(std::mem::offset_of!(BatchValue, backing) == 0x38);
    assert!(size_of::<(BatchHash, PrimaryValue)>() == 0x78);
    assert!(size_of::<(BatchHash, BatchValue)>() == 0x68);
};

// Keep the two alloc searches at the call boundaries observed in the ELF.
#[inline(never)]
fn search<T>(rows: &VecDeque<(BatchHash, T)>, key: &BatchHash) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

impl BatchStore {
    pub fn lookup(&self, key: &BatchHash) -> Option<&BatchValue> {
        let first = match &self.primary {
            BatchMap::Ring(rows) => search(rows, key)
                .ok()
                .and_then(|i| rows.get(i))
                .map(|(_, v)| &v.batch),
            BatchMap::Tree(tree) => tree.get(key).map(|v| &v.batch),
        };
        if first.is_some() {
            first
        } else {
            match &self.fallback {
                BatchMap::Ring(rows) => search(rows, key)
                    .ok()
                    .and_then(|i| rows.get(i))
                    .map(|(_, v)| v),
                BatchMap::Tree(tree) => tree.get(key),
            }
        }
    }
}
