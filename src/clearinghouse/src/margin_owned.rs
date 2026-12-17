//! Ownership recovery for #115 0x38b4cb0 and its 32-byte tier values.
//! Names are reconstructed; opaque prefix words are preserved without interpretation.
use crate::margin_resolver::{Resolved, StoredTable};
use crate::margin_tiers::{TierRow, TierStorage};

impl Clone for TierRow {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix,
            deduction: self.deduction,
            leverage: self.leverage,
        }
    }
}
impl Clone for TierStorage {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::Flat(rows) => Self::Flat(rows.clone()),
            Self::Tree(rows) => Self::Tree(rows.clone()),
        }
    }
}
impl Resolved<'_> {
    /// Copy a borrowed table into independently owned storage, preserving
    /// representation, row order, all value fields, and metadata.
    pub fn into_owned(self) -> StoredTable {
        let Resolved {
            name,
            tiers,
            metadata,
        } = self;
        StoredTable {
            name: name.to_owned(),
            tiers: tiers.clone(),
            metadata,
        }
    }
}
