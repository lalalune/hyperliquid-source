#![forbid(unsafe_code)]
//! Compact segmented volume fold at node #115 0x5ab7f60.
//! Adapted from RE-004-node115-whole-fees-proof/fold.rs using safe, linked
//! fees projections. The compact model has its perp pointer at +0x7c8.
use node115_fees::volume_fold::{accumulate_compact, SubaccountFold, VolumeMaps};
use node115_fees::UserAddress;
use std::slice::Iter;

pub type CompactMaps = VolumeMaps<116>;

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

#[inline(never)]
pub fn batch(rows: Batch, seed: u64, maps: &&CompactMaps) -> u64 {
    let view = SubaccountFold { maps };
    rows.into_iter()
        .flatten()
        .fold(seed, |sum, row| accumulate_compact(&view, sum, &row.key))
}

/// Fold the leading key, first range, middle batch, and final range in order.
/// Repeated keys contribute once per occurrence, even across range boundaries.
#[inline(never)]
pub fn sum(segments: Segments, seed: u64, maps: &CompactMaps) -> u64 {
    let mut total = seed;
    if segments.leading.0 != 2 {
        let view = SubaccountFold { maps: &maps };
        if segments.leading.0 == 1 {
            let item = (total, segments.leading.1);
            total = accumulate_compact(&view, item.0, &item.1);
        }
    }
    if let Some((middle, first, last)) = segments.ranges {
        let captured = maps;
        let run = |value, rows: Iter<Row>| {
            let view = SubaccountFold { maps: &captured };
            rows.fold(value, |sum, row| {
                let item = (sum, row.key);
                accumulate_compact(&view, item.0, &item.1)
            })
        };
        if let Some(rows) = first {
            total = run(total, rows);
        }
        if let Some(rows) = middle {
            total = batch(rows, total, &captured);
        }
        if let Some(rows) = last {
            total = run(total, rows);
        }
    }
    total
}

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
