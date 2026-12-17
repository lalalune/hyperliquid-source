#![no_std]
#![forbid(unsafe_code)]

//! First row and root selection at node #115 0x2bee760.
//! The caller supplies the row count and the selected root's live keys.
//! No native pointers, diagnostic calls or subsequent tree walks are modeled.

use node115_quantity_preparation::pdi_range::MULTIPLIER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PdiLookup {
    id: u64,
    row: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootStep {
    Absent,
    Hit(usize),
    LeafMiss(usize),
    Descend(usize),
}

impl PdiLookup {
    /// Use the generated word, even if a local offset carried into another row.
    /// None selects the diagnostic edge at 0x2beebd5.
    pub fn select(id: u64, row_count: u64) -> Option<Self> {
        let row = id / MULTIPLIER;
        (row < row_count).then_some(Self { id, row })
    }

    pub fn row(self) -> u64 {
        self.row
    }

    /// Relative to the array at state+0x7c8. Even u64::MAX / 10000
    /// times this stride fits in a u64.
    pub fn byte_offset(self) -> u64 {
        self.row * 0x510
    }

    /// Supply sorted live keys and height for a present root. A hit stops
    /// even at an internal node. A miss selects the first greater key's edge
    /// (the rightmost edge if every key is smaller).
    pub fn probe(self, root: Option<(&[u64], u64)>) -> RootStep {
        let Some((keys, height)) = root else {
            return RootStep::Absent;
        };
        let index = keys.partition_point(|&key| key < self.id);
        if keys.get(index) == Some(&self.id) {
            RootStep::Hit(index)
        } else if height == 0 {
            RootStep::LeafMiss(index)
        } else {
            RootStep::Descend(index)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_quantity_preparation::pdi_range::PdiRange;

    #[test]
    fn crossing_a_row_rechecks_bounds_and_keeps_the_full_key() {
        let range = PdiRange::new(0, 10_001, 1).unwrap();
        let last = range.get(10_000).unwrap();
        assert_eq!(
            PdiLookup::select(range.get(9999).unwrap(), 2)
                .unwrap()
                .row(),
            1
        );
        assert_eq!(PdiLookup::select(last, 2), None);
        let lookup = PdiLookup::select(last, 3).unwrap();
        assert_eq!(lookup.byte_offset(), 0xa20);
        assert_eq!(lookup.probe(Some((&[0, 20_000], 1))), RootStep::Hit(1));
    }

    #[test]
    fn unsigned_root_edges() {
        let lookup = PdiLookup::select(1 << 63, u64::MAX).unwrap();
        assert_eq!(lookup.probe(None), RootStep::Absent);
        assert_eq!(lookup.probe(Some((&[], 0))), RootStep::LeafMiss(0));
        assert_eq!(
            lookup.probe(Some((&[1, u64::MAX], 1))),
            RootStep::Descend(1)
        );
        assert_eq!(lookup.probe(Some((&[1, 2], 0))), RootStep::LeafMiss(2));
    }
}
