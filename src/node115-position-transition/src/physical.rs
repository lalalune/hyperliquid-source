//! Two ring inputs at 0x4205f50 with physical storage after promotion.
use crate::{
    merge::{Position, Saturation},
    ring::PositionRing,
    tree::{self, UpdateError},
};

/// The tree image starts with the complete 40-byte collection header.
/// Its pointers are offsets from the start of the image.
#[derive(Debug)]
pub enum Storage {
    Ring { rows: PositionRing, active: u64 },
    Tree(Vec<u8>),
}

fn payload(row: &Position) -> [u8; 64] {
    let mut bytes = [0; 64];
    bytes[..16].copy_from_slice(&row.header);
    bytes[16..24].copy_from_slice(&row.size.to_le_bytes());
    for (word, adjustment) in bytes[24..48].chunks_exact_mut(8).zip(row.adjustments) {
        word.copy_from_slice(&adjustment.to_le_bytes());
    }
    bytes[48..56].copy_from_slice(&row.value.to_le_bytes());
    bytes[56..].copy_from_slice(&row.tail);
    bytes
}

impl PositionRing {
    /// Both inputs are sorted unique rings of at most 64 rows, tags 0 or 1.
    /// The occupied pass removes shared rows, so every residual is vacant.
    pub fn combine_physical(
        mut self,
        mut source: Self,
        mut active: u64,
        report: impl FnMut(u64, Saturation),
    ) -> Result<Storage, UpdateError> {
        self.merge_shared(&mut source, &mut active, report);
        let mut tree = None;
        for &entry in source.visits() {
            if tree.is_none() && self.upsert(entry).is_err() {
                let sorted: Vec<_> = self.visits().map(|e| (e.key, payload(&e.row))).collect();
                tree =
                    Some(tree::bulk_from_sorted(&sorted, active).ok_or(UpdateError::InvalidImage)?);
            }
            // The converting miss itself still needs insertion at 0x3cd9494.
            if let Some(image) = &mut tree {
                tree::upsert_growing(image, 8, entry.key, payload(&entry.row))?;
            }
            if entry.row.size != 0 {
                active = active.saturating_add(1);
                if let Some(image) = &mut tree {
                    image[32..40].copy_from_slice(&active.to_le_bytes());
                }
            }
        }
        Ok(match tree {
            Some(image) => Storage::Tree(image),
            None => Storage::Ring { rows: self, active },
        })
    }
}
