//! Physical position merges at 0x4205f50.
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
        self,
        source: Self,
        active: u64,
        report: impl FnMut(u64, Saturation),
    ) -> Result<Storage, UpdateError> {
        Storage::Ring { rows: self, active }.combine_ring(source, report)
    }

    fn insert_residuals(
        mut self,
        residuals: impl Iterator<Item = crate::ring::Entry>,
        mut active: u64,
    ) -> Result<Storage, UpdateError> {
        let mut tree = None;
        for entry in residuals {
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

impl PositionRing {
    /// Collect a complete tree iterator as at 0x3db0ea0. The first tag 2
    /// stops writes, but the iterator still drains and releases all nodes.
    /// Requires a structurally valid disjoint image. The spare slots in
    /// this offline representation have no observable target contents.
    pub fn collect_tree(
        image: &[u8],
        mut release: impl FnMut(usize, usize),
    ) -> Result<Self, UpdateError> {
        let length = u64::from_le_bytes(
            image
                .get(24..32)
                .ok_or(UpdateError::InvalidImage)?
                .try_into()
                .unwrap(),
        ) as usize;
        if length > image.len() / 72 {
            return Err(UpdateError::InvalidImage);
        }
        let mut slots = Vec::with_capacity(length);
        let mut live = None;
        tree::consume_order(image, |visit| match visit {
            tree::Visit::Release { node, size } => release(node, size),
            tree::Visit::Row { key, bytes, .. } if live.is_none() => {
                let entry = crate::ring::Entry {
                    key,
                    row: decode(&bytes),
                };
                if bytes[..4] == 2u32.to_le_bytes() {
                    live = Some(slots.len());
                    // The model stores initialized slots up to capacity.
                    slots.resize(length, entry);
                } else {
                    slots.push(entry);
                }
            }
            tree::Visit::Row { .. } => {}
        })?;
        let live = live.unwrap_or(length);
        Self::from_slots(slots, 0, live).ok_or(UpdateError::InvalidImage)
    }
}

/// Offset namespace of a retired node in a physical merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeOwner {
    Source,
    Snapshot,
    Destination,
}

/// Ring buffers retired during the two position traversals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingOwner {
    Snapshot,
    Source,
}

fn demote(
    image: &[u8],
    release: &mut impl FnMut(TreeOwner, usize, usize),
) -> Result<PositionRing, UpdateError> {
    PositionRing::collect_tree(image, |node, size| {
        release(TreeOwner::Destination, node, size)
    })
}

impl Storage {
    /// Continue merging after a previous promotion. Inputs must be sorted
    /// unique collections with live tags 0/1 and at most 64 source entries.
    /// The active count belongs to the destination in either representation.
    pub fn combine_ring(
        self,
        source: PositionRing,
        report: impl FnMut(u64, Saturation),
    ) -> Result<Self, UpdateError> {
        self.combine_source(MergeSource::Ring(source), report, |_, _, _| {}, |_, _| {})
    }

    /// Merge two sorted unique collections (tags 0/1). Only the
    /// destination's active count survives the handoff at 0x42062c6.
    pub fn combine(
        self,
        source: Storage,
        report: impl FnMut(u64, Saturation),
    ) -> Result<Self, UpdateError> {
        self.combine_with_source_releases(source, report, |_, _| {})
    }

    /// Observe source tree node retirement across both merge passes.
    /// Offsets refer to the original source image. Excludes destination,
    /// snapshot and ring allocations, and cleanup after errors.
    pub fn combine_with_source_releases(
        self,
        source: Storage,
        report: impl FnMut(u64, Saturation),
        mut release: impl FnMut(usize, usize),
    ) -> Result<Self, UpdateError> {
        self.combine_with_tree_releases(source, report, |owner, node, size| {
            if owner == TreeOwner::Source {
                release(node, size)
            }
        })
    }

    /// Report (owner, image offset, allocation bytes) in traversal order.
    /// The snapshot uses merge_snapshot offsets. Only successful merges
    /// of valid images are modeled. Ring storage and unwind are excluded.
    pub fn combine_with_tree_releases(
        self,
        source: Storage,
        report: impl FnMut(u64, Saturation),
        release: impl FnMut(TreeOwner, usize, usize),
    ) -> Result<Self, UpdateError> {
        self.combine_with_releases(source, report, release, |_, _| {})
    }

    /// Observe tree nodes and the ring buffers retired at iterator exhaustion.
    /// The ring callback receives the owner and allocation size in bytes.
    /// Excludes growth, promotion temporaries and unwind.
    pub fn combine_with_releases(
        self,
        source: Storage,
        report: impl FnMut(u64, Saturation),
        tree_release: impl FnMut(TreeOwner, usize, usize),
        ring_release: impl FnMut(RingOwner, usize),
    ) -> Result<Self, UpdateError> {
        self.combine_source(source.try_into()?, report, tree_release, ring_release)
    }

    fn combine_source<F: FnMut(TreeOwner, usize, usize)>(
        self,
        mut source: MergeSource,
        mut report: impl FnMut(u64, Saturation),
        mut release: F,
        mut ring_release: impl FnMut(RingOwner, usize),
    ) -> Result<Self, UpdateError> {
        let mut retire = |owner, capacity: usize| {
            if capacity != 0 {
                ring_release(owner, capacity * size_of::<crate::ring::Entry>());
            }
        };
        let mut image = match self {
            Self::Ring {
                mut rows,
                mut active,
            } => {
                let snapshot = rows.snapshot();
                let capacity = snapshot.shape().0;
                for entry in snapshot.into_visits() {
                    if let Some(other) = source.remove_with_release(entry.key, |node, size| {
                        release(TreeOwner::Source, node, size)
                    }) {
                        let row = rows.occupied(entry.key).ok_or(UpdateError::InvalidImage)?;
                        if let Some(next) =
                            crate::book::merge_occupied(row, Some(&other), active, |event| {
                                report(entry.key, event)
                            })
                        {
                            active = next;
                        }
                    }
                }
                retire(RingOwner::Snapshot, capacity);
                let capacity = source.ring_capacity();
                let result = rows.insert_residuals(
                    source.residuals(|node, size| release(TreeOwner::Source, node, size)),
                    active,
                )?;
                retire(RingOwner::Source, capacity);
                return Ok(result);
            }
            Self::Tree(image) => image,
        };
        let mut active = u64::from_le_bytes(
            image
                .get(32..40)
                .ok_or(UpdateError::InvalidImage)?
                .try_into()
                .unwrap(),
        );
        let snapshot = tree::merge_snapshot(&image)?;
        let length = u64::from_le_bytes(image[24..32].try_into().unwrap());
        let mut ring = None;
        let mut status = Ok(());
        let mut apply = |entry: crate::ring::Entry, release: &mut F| -> Result<(), UpdateError> {
            let key = entry.key;
            let Some(other) = source.remove_with_release(entry.key, |node, size| {
                release(TreeOwner::Source, node, size)
            }) else {
                return Ok(());
            };
            let mut row = entry.row;
            let next = crate::book::merge_occupied(&mut row, Some(&other), active, |event| {
                report(key, event)
            });
            // 0x3cd25ef dispatches on length at writeback. The iterator
            // remains on the independent tree even after a conversion.
            if length < 32 {
                let rows = match &mut ring {
                    Some(rows) => rows,
                    None => ring.insert(demote(&image, release)?),
                };
                *rows.occupied(key).ok_or(UpdateError::InvalidImage)? = row;
            } else {
                tree::upsert(&mut image, 8, key, payload(&row))?
                    .ok_or(UpdateError::InvalidImage)?;
            }
            if let Some(count) = next {
                active = count;
                image[32..40].copy_from_slice(&active.to_le_bytes());
            }
            Ok(())
        };
        tree::consume_order(&snapshot, |visit| {
            if status.is_err() {
                return;
            }
            match visit {
                tree::Visit::Release { node, size } => release(TreeOwner::Snapshot, node, size),
                tree::Visit::Row { key, bytes, .. } => {
                    status = apply(
                        crate::ring::Entry {
                            key,
                            row: decode(&bytes),
                        },
                        &mut release,
                    );
                }
            }
        })?;
        status?;
        // A nonempty valid tree yields its leftmost row before any release.
        // An empty tree can still own a root, drained below without writing.
        if length < 32 && ring.is_none() && !source.is_empty() {
            ring = Some(demote(&image, &mut release)?);
        }
        let capacity = source.ring_capacity();
        let residuals = source.residuals(|node, size| release(TreeOwner::Source, node, size));
        let result = if let Some(rows) = ring {
            rows.insert_residuals(residuals, active)?
        } else {
            for entry in residuals {
                tree::upsert_growing(&mut image, 8, entry.key, payload(&entry.row))?;
                active = active.saturating_add(u64::from(entry.row.size != 0));
            }
            image[32..40].copy_from_slice(&active.to_le_bytes());
            Self::Tree(image)
        };
        retire(RingOwner::Source, capacity);
        Ok(result)
    }
}

/// Source tree retains the supplied node layout until conversion or drain.
#[derive(Debug)]
pub struct SourceTree(tree::RemovalTree);

impl SourceTree {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn image(&self) -> &[u8] {
        self.0.image()
    }
}

impl IntoIterator for SourceTree {
    type Item = (u64, Position);
    type IntoIter = std::iter::Map<tree::SourceCursor, fn((u64, [u8; 64])) -> Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0
            .into_cursor()
            .map(|(key, bytes)| (key, decode(&bytes)))
    }
}

#[derive(Debug)]
pub enum MergeSource {
    Ring(PositionRing),
    Tree(SourceTree),
}

impl TryFrom<Storage> for MergeSource {
    type Error = UpdateError;

    fn try_from(storage: Storage) -> Result<Self, Self::Error> {
        match storage {
            Storage::Ring { rows, .. } => Ok(Self::Ring(rows)),
            Storage::Tree(image) => Ok(Self::Tree(SourceTree(tree::RemovalTree::new(image)?))),
        }
    }
}

impl MergeSource {
    // Removal may have converted a tree into a ring since entry.
    fn ring_capacity(&self) -> usize {
        match self {
            Self::Ring(rows) => rows.shape().0,
            Self::Tree(_) => 0,
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Ring(rows) => rows.shape().2 == 0,
            Self::Tree(rows) => rows.is_empty(),
        }
    }

    // Both representations drain in ascending unsigned order.
    fn residuals(
        self,
        mut release: impl FnMut(usize, usize),
    ) -> impl Iterator<Item = crate::ring::Entry> {
        let (ring, mut tree) = match self {
            Self::Ring(rows) => (Some(rows), None),
            Self::Tree(rows) => (None, Some(rows.0.into_cursor())),
        };
        ring.into_iter().flat_map(PositionRing::into_visits).chain(
            std::iter::from_fn(move || tree.as_mut()?.next_with_release(&mut release)).map(
                |(key, bytes)| crate::ring::Entry {
                    key,
                    row: decode(&bytes),
                },
            ),
        )
    }

    /// 0x3ce5cf0 checks length even on misses and leaves active untouched.
    pub fn remove(&mut self, key: u64) -> Option<Position> {
        self.remove_with_release(key, |_, _| {})
    }

    fn remove_with_release(
        &mut self,
        key: u64,
        mut release: impl FnMut(usize, usize),
    ) -> Option<Position> {
        match self {
            Self::Ring(rows) => rows.remove(key),
            Self::Tree(rows) => {
                let result = rows
                    .0
                    .remove_with_release(key, &mut release)
                    .map(|bytes| decode(&bytes));
                let len = rows.len();
                if len < 32 {
                    *self = Self::Ring(
                        PositionRing::collect_tree(rows.image(), release)
                            .expect("validated source tree"),
                    );
                }
                result
            }
        }
    }
}
