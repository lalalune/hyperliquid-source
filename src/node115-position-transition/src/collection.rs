//! Logical position union at node #115 VA 0x4205f50.
use crate::book::merge_occupied;
use crate::merge::{Position, Saturation};
use std::collections::BTreeMap;

/// Projection of the keyed rows and the independent word at offset 32.
/// Valid entries have a first dword other than the end marker 2.
/// The map represents unsigned key order, not the target container ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionBook {
    pub rows: BTreeMap<u64, Position>,
    pub active: u64,
}

impl PositionBook {
    /// Combine valid collections. Only the destination's count is read.
    /// The callback receives the key for each returning merge diagnostic.
    pub fn combine(mut self, mut incoming: Self, mut report: impl FnMut(u64, Saturation)) -> Self {
        // Replacements preserve keys. Iterating the original keys in place
        // therefore visits the same positions as the caller's snapshot.
        for (&key, row) in &mut self.rows {
            let other = incoming.rows.remove(&key);
            if let Some(count) =
                merge_occupied(row, other.as_ref(), self.active, |e| report(key, e))
            {
                self.active = count;
            }
        }
        // The second traversal bypasses pair arithmetic, even for zero size.
        for (key, row) in incoming.rows {
            self.rows.insert(key, row);
            if row.size != 0 {
                self.active = self.active.saturating_add(1);
            }
        }
        self
    }
}
