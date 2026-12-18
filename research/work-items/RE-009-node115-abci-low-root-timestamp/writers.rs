#![forbid(unsafe_code)]
use chrono::{DateTime, Utc};
use root_writers::Writer;
#[cfg(test)]
use std::io::Write;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Node { Children(Vec<Option<Node>>), Leaf(Box<Writer>) }
#[repr(u8)]
#[derive(Debug, PartialEq)]
pub enum Error { NotLeaf, NotBranch, Unknown, ChildCount }

#[inline(never)]
pub fn timestamp(value: &DateTime<Utc>, node: &mut Node) -> Result<(), Error> {
    let Node::Leaf(out) = node else { return Err(Error::NotLeaf); };
    root_timestamp::write_time(value.clone(), out);
    Ok(())
}
fn main() { std::hint::black_box(timestamp as *const ()); }

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;
    use root_writers::Digest;

    fn encoded(value: &DateTime<Utc>, cap: usize) -> [u8; 32] {
        let mut node = Node::Leaf(Box::new(Writer::with_capacity(cap, Digest::default())));
        assert_eq!(timestamp(value, &mut node), Ok(()));
        let Node::Leaf(mut out) = node else { unreachable!() };
        out.flush().unwrap();
        out.get_ref().finish()
    }

    #[test]
    fn epoch_seconds_and_fraction_are_separate_little_endian_fields() {
        // Negative timestamps use floor seconds, not truncation toward zero.
        for (seconds, nanos) in [(0i64, 0u32), (-1, 999_999_999),
                                 (951_782_400, 123_456_789), (1_483_228_799, 1_500_000_000)] {
            let value = DateTime::from_timestamp(seconds, nanos).unwrap();
            let mut expected = Vec::from(seconds.to_le_bytes());
            expected.extend(nanos.to_le_bytes());
            let mut sink = Digest::default();
            sink.write_all(&expected).unwrap();
            for cap in [0, 1, 4, 7, 8, 9, 11, 12, 13, 32768] {
                assert_eq!(encoded(&value, cap), sink.finish());
            }
            let mut node = Node::Leaf(Box::new(Writer::with_capacity(13, Digest::default())));
            timestamp(&value, &mut node).unwrap();
            let Node::Leaf(out) = node else { unreachable!() };
            assert_eq!(out.buffer(), expected);
        }
    }

    #[test]
    fn proleptic_calendar_and_century_boundaries() {
        // Days since CE computed from Gregorian calendar anchors; Unix day=719163.
        for (year, month, day, ce) in [(-399, 1, 1, 1 - 146097),
            (0, 1, 1, -365), (0, 12, 31, 0), (1, 1, 1, 1),
            (1900, 2, 28, 693654), (1900, 3, 1, 693655),
            (2000, 2, 29, 730179), (2000, 3, 1, 730180)] {
            let value = NaiveDate::from_ymd_opt(year, month, day).unwrap()
                .and_hms_nano_opt(23, 59, 59, 42).unwrap().and_utc();
            let expected_seconds = (i64::from(ce) - 719163) * 86400 + 86399;
            let mut node = Node::Leaf(Box::new(Writer::with_capacity(13, Digest::default())));
            timestamp(&value, &mut node).unwrap();
            let Node::Leaf(out) = node else { unreachable!() };
            assert_eq!(&out.buffer()[..8], &expected_seconds.to_le_bytes());
            assert_eq!(&out.buffer()[8..], &42u32.to_le_bytes());
        }
    }

    #[test]
    fn branch_has_no_side_effect_and_invalid_calendar_is_not_constructed() {
        let mut branch = Node::Children(vec![None]);
        assert_eq!(timestamp(&DateTime::<Utc>::MIN_UTC, &mut branch), Err(Error::NotLeaf));
        assert_eq!(timestamp(&DateTime::<Utc>::MAX_UTC, &mut branch), Err(Error::NotLeaf));
        assert!(matches!(branch, Node::Children(v) if matches!(v.as_slice(), [None])));
        assert!(NaiveDate::from_ymd_opt(1900, 2, 29).is_none());
        assert!(DateTime::from_timestamp(0, 1_000_000_000).is_none());
    }
}
