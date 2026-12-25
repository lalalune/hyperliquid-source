#![forbid(unsafe_code)]
//! Segmented volume folds at node #115 0x5ab7f60 and 0x5ab80d0.
//! Adapted from RE-004-node115-whole-fees-proof/fold.rs using safe, linked
//! fees projections. The compact model has its perp pointer at +0x7c8, the extended at +0x1338.
use node115_fees::volume_fold::{
    accumulate_compact, accumulate_extended, SubaccountFold, VolumeMaps,
};
use node115_fees::UserAddress;
use std::slice::Iter;

pub type CompactMaps = VolumeMaps<116>;
pub type ExtendedMaps = VolumeMaps<482>;

#[repr(C)]
pub struct Row {
    pub prefix: [u64; 3],
    pub key: UserAddress,
    pub tail: [u8; 20],
}

type Batch<'a> = Option<&'a Vec<Row>>;
type Range<'a> = Option<Iter<'a, Row>>;

/// The outer option skips all three ranges. The inner discriminant
/// distinguishes a skipped middle batch from a missing lookup result.
/// Both cases leave the seed unchanged.
pub struct Segments<'a> {
    pub leading: (u8, UserAddress),
    pub ranges: Option<(Option<Batch<'a>>, Range<'a>, Range<'a>)>,
}

// Keep both calls statically bound to the same map layout.
macro_rules! segmented_fold {
    ($sum_fn:ident, $batch_fn:ident, $maps_ty:ty, $single:ident) => {
        #[inline(never)]
        pub fn $batch_fn(rows: Batch, seed: u64, maps: &&$maps_ty) -> u64 {
            let view = SubaccountFold { maps };
            rows.into_iter()
                .flatten()
                .fold(seed, |sum, row| $single(&view, sum, &row.key))
        }

        /// Fold the leading key, first range, middle batch, and final range in order.
        /// Repeated keys contribute once per occurrence, even across range boundaries.
        #[inline(never)]
        pub fn $sum_fn(segments: Segments, seed: u64, maps: &$maps_ty) -> u64 {
            let mut total = seed;
            if segments.leading.0 != 2 {
                let view = SubaccountFold { maps: &maps };
                if segments.leading.0 == 1 {
                    let item = (total, segments.leading.1);
                    total = $single(&view, item.0, &item.1);
                }
            }
            if let Some((middle, first, last)) = segments.ranges {
                let captured = maps;
                let run = |value, rows: Iter<Row>| {
                    let view = SubaccountFold { maps: &captured };
                    rows.fold(value, |sum, row| {
                        let item = (sum, row.key);
                        $single(&view, item.0, &item.1)
                    })
                };
                if let Some(rows) = first {
                    total = run(total, rows);
                }
                if let Some(rows) = middle {
                    total = $batch_fn(rows, total, &captured);
                }
                if let Some(rows) = last {
                    total = run(total, rows);
                }
            }
            total
        }
    };
}

segmented_fold!(sum, batch, CompactMaps, accumulate_compact);
segmented_fold!(
    sum_extended,
    batch_extended,
    ExtendedMaps,
    accumulate_extended
);

#[cfg(test)]
mod tests {
    use super::*;
    use node115_fees::volume_fold::{PerpKey, PerpVenue, PerpVolume, SpotVolume};
    use std::mem::{offset_of, size_of};

    fn row(byte: u8) -> Row {
        Row {
            prefix: [u64::MAX; 3],
            key: [byte; 20],
            tail: [0xff; 20],
        }
    }

    #[test]
    fn compact_descriptor_and_rows() {
        assert_eq!((size_of::<Row>(), offset_of!(Row, key)), (64, 24));
        assert_eq!(offset_of!(Segments, leading), 48);
        assert_eq!(offset_of!(CompactMaps, perps), 0x7c0);
    }

    #[test]
    fn extended_batches_and_range_boundaries() {
        assert_eq!(offset_of!(ExtendedMaps, perps), 0x1330);
        let mut spot = SpotVolume::default();
        (spot.scaled, spot.raw) = (3, 100);
        let mut perp = PerpVolume::default();
        (perp.scaled, perp.raw) = (7, 200);
        let venue = PerpVenue::new([(PerpKey([2; 20]), perp)].into());
        let maps = ExtendedMaps::new([([1; 20], spot)].into(), vec![venue]);
        let first = [row(2), row(9)];
        let middle = vec![row(1), row(2), row(1)];
        let last = [row(1)];
        assert_eq!(batch_extended(None, 11, &&maps), 11);
        assert_eq!(batch_extended(Some(&vec![]), 11, &&maps), 11);
        assert_eq!(batch_extended(Some(&middle), 11, &&maps), 24);
        for tag in [0, 1, 2] {
            let lead = if tag == 1 { 3 } else { 0 };
            let fold = |ranges, seed| {
                sum_extended(
                    Segments {
                        leading: (tag, [1; 20]),
                        ranges,
                    },
                    seed,
                    &maps,
                )
            };
            assert_eq!(fold(None, 11), 11 + lead);
            for absent in [None, Some(None)] {
                assert_eq!(
                    fold(Some((absent, Some(first.iter()), None)), 11),
                    18 + lead
                );
            }
            let ranges = || Some((Some(Some(&middle)), Some(first.iter()), Some(last.iter())));
            assert_eq!(fold(ranges(), 11), 34 + lead);
            assert_eq!(fold(ranges(), u64::MAX - 23 - lead), u64::MAX);
            assert_eq!(fold(ranges(), u64::MAX - 22 - lead), u64::MAX);
        }
    }

    #[test]
    fn tags_missing_rows_duplicates_and_carry() {
        let mut spot = SpotVolume::default();
        (spot.scaled, spot.raw) = (2, 11);
        let mut perp = PerpVolume::default();
        (perp.scaled, perp.raw) = (5, 23);
        let venue = PerpVenue::new([(PerpKey([2; 20]), perp)].into());
        let maps = CompactMaps::new([([1; 20], spot)].into(), vec![venue]);
        let first = [row(1), row(3)];
        let middle = vec![row(2), row(1)];
        let last = [row(2)];
        let fold = |tag, ranges, seed| {
            sum(
                Segments {
                    leading: (tag, [1; 20]),
                    ranges,
                },
                seed,
                &maps,
            )
        };
        for tag in [0, 1, 2] {
            let base = if tag == 1 { 9 } else { 7 };
            assert_eq!(fold(tag, None, 7), base);
            for absent in [None, Some(None)] {
                assert_eq!(
                    fold(
                        tag,
                        Some((absent, Some(first.iter()), Some(last.iter()))),
                        7
                    ),
                    base + 7
                );
            }
            let all = || Some((Some(Some(&middle)), Some(first.iter()), Some(last.iter())));
            assert_eq!(fold(tag, all(), 7), base + 14);
        }
        assert_eq!(fold(1, None, u64::MAX - 2), u64::MAX);
        assert_eq!(fold(1, None, u64::MAX - 1), u64::MAX);
    }
}
