use crate::{book::merge_occupied, merge::Saturation, ring::PositionRing};

impl PositionRing {
    /// First pass of 0x4205f50 for sorted, unique ring inputs. Leaves the
    /// source ready for residual iteration. Only destination count changes.
    pub fn merge_shared(
        &mut self,
        source: &mut Self,
        active: &mut u64,
        mut report: impl FnMut(u64, Saturation),
    ) {
        for entry in self.snapshot().visits() {
            let other = source.remove(entry.key);
            let row = self
                .occupied(entry.key)
                .expect("snapshot key remains occupied");
            if let Some(next) =
                merge_occupied(row, other.as_ref(), *active, |e| report(entry.key, e))
            {
                *active = next;
            }
        }
    }
}

/// Storage after the residual pass. The tree models only unsigned order
/// and row contents. Its native node layout is outside this projection.
#[derive(Debug)]
pub enum CombinedRows {
    Ring(PositionRing),
    Tree(std::collections::BTreeMap<u64, crate::merge::Position>),
}

impl PositionRing {
    /// Both passes of 0x4205f50 for two sorted unique rings with valid rows.
    /// The source count is unused. A missing key at length 64 promotes
    /// before insertion, even if the destination still has spare slots.
    pub fn combine_rings(
        mut self,
        mut source: Self,
        mut active: u64,
        report: impl FnMut(u64, Saturation),
    ) -> (CombinedRows, u64) {
        self.merge_shared(&mut source, &mut active, report);
        let mut rows = CombinedRows::Ring(self);
        for &entry in source.visits() {
            match &mut rows {
                CombinedRows::Ring(ring) => {
                    if let Err(pending) = ring.upsert(entry) {
                        let mut tree: std::collections::BTreeMap<_, _> =
                            ring.visits().map(|e| (e.key, e.row)).collect();
                        tree.insert(pending.key, pending.row);
                        rows = CombinedRows::Tree(tree);
                    }
                }
                CombinedRows::Tree(tree) => {
                    tree.insert(entry.key, entry.row);
                }
            }
            if entry.row.size != 0 {
                active = active.saturating_add(1);
            }
        }
        (rows, active)
    }
}
