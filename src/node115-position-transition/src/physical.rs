//! Physical position merges at 0x4205f50 with a ring source.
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

fn decode(bytes: &[u8; 64]) -> Position {
    let signed = |i| i64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
    Position {
        header: bytes[..16].try_into().unwrap(),
        size: signed(16),
        adjustments: [signed(24), signed(32), signed(40)],
        value: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
        tail: bytes[56..].try_into().unwrap(),
    }
}

impl Storage {
    /// Continue merging after a previous promotion. Inputs must be sorted
    /// unique collections with live tags 0/1 and at most 64 source entries.
    /// The active count belongs to the destination in either representation.
    pub fn combine_ring(
        self,
        mut source: PositionRing,
        mut report: impl FnMut(u64, Saturation),
    ) -> Result<Self, UpdateError> {
        let mut image = match self {
            Self::Ring { rows, active } => return rows.combine_physical(source, active, report),
            Self::Tree(image) => image,
        };
        let mut active = u64::from_le_bytes(
            image
                .get(32..40)
                .ok_or(UpdateError::InvalidImage)?
                .try_into()
                .unwrap(),
        );
        // 0x3cd25ef checks length on the first write, even on a hit.
        // Any live source forces at least one write in one of the passes.
        let length = u64::from_le_bytes(image[24..32].try_into().unwrap());
        if length < 32 && source.shape().2 != 0 {
            let mut slots = Vec::new();
            tree::consume_order(&image, |visit| {
                if let tree::Visit::Row { key, bytes, .. } = visit {
                    slots.push(crate::ring::Entry {
                        key,
                        row: decode(&bytes),
                    });
                }
            })?;
            return PositionRing::from_slots(slots, 0, length as usize)
                .ok_or(UpdateError::InvalidImage)?
                .combine_physical(source, active, report);
        }
        // The clone at 0x4205f92 supplies the original traversal order.
        // Queue only hits: replacements cannot affect other unique keys.
        let mut hits = Vec::new();
        tree::consume_order(&image, |visit| {
            if let tree::Visit::Row { key, bytes, .. } = visit {
                if let Some(other) = source.remove(key) {
                    hits.push((key, decode(&bytes), other));
                }
            }
        })?;
        for (key, mut row, other) in hits {
            if let Some(next) =
                crate::book::merge_occupied(&mut row, Some(&other), active, |event| {
                    report(key, event)
                })
            {
                active = next;
            }
            tree::upsert(&mut image, 8, key, payload(&row))?.ok_or(UpdateError::InvalidImage)?;
        }
        for entry in source.visits() {
            tree::upsert_growing(&mut image, 8, entry.key, payload(&entry.row))?;
            active = active.saturating_add(u64::from(entry.row.size != 0));
        }
        image[32..40].copy_from_slice(&active.to_le_bytes());
        Ok(Self::Tree(image))
    }
}

/// Working source of the two-pass position merge. The caller observes
/// returned rows and ordered residuals, not the source's allocation history.
#[derive(Debug)]
pub enum MergeSource {
    Ring(PositionRing),
    Tree(std::collections::BTreeMap<u64, Position>),
}

impl TryFrom<Storage> for MergeSource {
    type Error = UpdateError;

    fn try_from(storage: Storage) -> Result<Self, Self::Error> {
        match storage {
            Storage::Ring { rows, .. } => Ok(Self::Ring(rows)),
            Storage::Tree(image) => {
                let mut rows = std::collections::BTreeMap::new();
                let mut valid = true;
                tree::consume_order(&image, |visit| {
                    if let tree::Visit::Row { key, bytes, .. } = visit {
                        valid &= rows.last_key_value().is_none_or(|(&last, _)| last < key)
                            && bytes[..4] != 2u32.to_le_bytes();
                        rows.insert(key, decode(&bytes));
                    }
                })?;
                valid
                    .then_some(Self::Tree(rows))
                    .ok_or(UpdateError::InvalidImage)
            }
        }
    }
}

impl MergeSource {
    /// 0x3ce5cf0. A tree miss can also trigger conversion. A source
    /// collection's active counter is not used by this operation.
    pub fn remove(&mut self, key: u64) -> Option<Position> {
        match self {
            Self::Ring(rows) => rows.remove(key),
            Self::Tree(rows) => {
                let result = rows.remove(&key);
                let len = rows.len();
                if len < 32 {
                    let slots = std::mem::take(rows)
                        .into_iter()
                        .map(|(key, row)| crate::ring::Entry { key, row })
                        .collect();
                    *self = Self::Ring(PositionRing::from_slots(slots, 0, len).unwrap());
                }
                result
            }
        }
    }
}
