//! Custom margin table membership at metadata +0x30 (0x3c423b1).
use std::collections::{BTreeMap, VecDeque};

/// Values are never read during asset registration. Both stores assume
/// unique IDs. The deque must be sorted by unsigned ID in logical order.
#[derive(Clone, Debug)]
pub enum MarginTables<T> {
    Flat(VecDeque<(u32, T)>),
    Tree(BTreeMap<u32, T>),
}

impl<T> MarginTables<T> {
    /// Only the caller bypasses this lookup for built-in keys below 50.
    pub fn contains(&self, id: u32) -> bool {
        match self {
            Self::Flat(rows) => rows.binary_search_by(|(key, _)| key.cmp(&id)).is_ok(),
            Self::Tree(rows) => rows.contains_key(&id),
        }
    }
}

use super::asset::{AssetFailure, AssetMetadata, AssetRecord};

/// The record vector and the custom tables belong to the same metadata
/// object in 0x3c42130. Keep them together across registrations.
#[derive(Debug)]
pub struct IndexedMetadata<T> {
    pub assets: AssetMetadata,
    pub tables: MarginTables<T>,
}

impl<T> IndexedMetadata<T> {
    pub fn register_text(
        &mut self,
        record: AssetRecord,
        text: &str,
        exact: impl FnOnce(&str) -> Option<[u8; 16]>,
        binary: impl FnOnce(u64) -> Option<[u8; 16]>,
    ) -> Result<[u64; 2], AssetFailure<u16>> {
        self.assets
            .register_text(record, text, |key| self.tables.contains(key), exact, binary)
    }
}

impl<T> std::borrow::Borrow<AssetMetadata> for IndexedMetadata<T> {
    fn borrow(&self) -> &AssetMetadata {
        &self.assets
    }
}
