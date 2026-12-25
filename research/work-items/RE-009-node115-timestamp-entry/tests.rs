use super::*;
use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use root_writers::Digest;

fn pack(date: i32, seconds: u32, nanos: u32) -> Stamp {
    let fields = u64::from(date as u32) | (u64::from(seconds) << 32);
    Stamp {
        date_and_seconds: fields.to_le_bytes(),
        nanos,
    }
}

fn stamp(t: DateTime<Utc>) -> Stamp {
    let date = (t.year() << 13) | ((t.ordinal() as i32) << 4);
    pack(date, t.num_seconds_from_midnight(), t.nanosecond())
}

fn bytes(value: &Stamp) -> Vec<u8> {
    let mut node = Node::Leaf(Box::new(Writer::with_capacity(13, Digest::default())));
    assert_eq!(timestamp(value, &mut node), Ok(()));
    let Node::Leaf(out) = node else {
        unreachable!()
    };
    out.buffer().to_vec()
}

#[test]
fn layout_and_branch() {
    assert_eq!(std::mem::size_of::<Stamp>(), 12);
    assert_eq!(std::mem::align_of::<Stamp>(), 4);
    assert_eq!(std::mem::offset_of!(Stamp, nanos), 8);
    let mut branch = Node::Children(vec![None]);
    assert_eq!(
        timestamp(&pack(-1, u32::MAX, u32::MAX), &mut branch),
        Err(Error::NotLeaf)
    );
    assert!(matches!(branch, Node::Children(v) if matches!(v.as_slice(), [None])));
}

#[test]
fn unix_fields_and_buffer_boundaries() {
    for (secs, nanos) in [
        (0, 0),
        (-1, 999_999_999),
        (951_782_400, 123_456_789),
        (1_483_228_799, 1_500_000_000),
    ] {
        let input = stamp(DateTime::from_timestamp(secs, nanos).unwrap());
        let mut expected = secs.to_le_bytes().to_vec();
        expected.extend(nanos.to_le_bytes());
        assert_eq!(bytes(&input), expected);
        let mut reference = Digest::default();
        reference.write_all(&expected).unwrap();
        for cap in [0, 1, 4, 7, 8, 9, 11, 12, 13, 32768] {
            let mut node = Node::Leaf(Box::new(Writer::with_capacity(cap, Digest::default())));
            timestamp(&input, &mut node).unwrap();
            let Node::Leaf(mut out) = node else {
                unreachable!()
            };
            out.flush().unwrap();
            assert_eq!(out.get_ref().finish(), reference.finish());
        }
    }
}

#[test]
fn full_gregorian_cycle_including_year_zero() {
    let mut date = NaiveDate::from_ymd_opt(-200, 1, 1).unwrap();
    for _ in 0..146_097 {
        let t = date.and_hms_nano_opt(23, 59, 59, 42).unwrap().and_utc();
        let actual = bytes(&stamp(t));
        assert_eq!(&actual[..8], t.timestamp().to_le_bytes());
        assert_eq!(&actual[8..], 42u32.to_le_bytes());
        date = date.succ_opt().unwrap();
    }
    assert_eq!(date, NaiveDate::from_ymd_opt(200, 1, 1).unwrap());
}

#[test]
fn packed_words_are_not_calendar_validated() {
    for y in [-262144i32, -400, -1, 0, 1, 399, 400, 262143] {
        for o in [0, 1, 365, 366, 511] {
            for seconds in [0, 86_399, u32::MAX] {
                let year = i64::from(y) - 1;
                let d = 365 * year + year.div_euclid(4) - year.div_euclid(100)
                    + year.div_euclid(400)
                    + i64::from(o)
                    - 719_163;
                for flags in 0..16 {
                    let input = pack((y << 13) | (o << 4) | flags, seconds, u32::MAX);
                    let actual = bytes(&input);
                    assert_eq!(
                        &actual[..8],
                        (d * 86_400 + i64::from(seconds)).to_le_bytes()
                    );
                    assert_eq!(&actual[8..], u32::MAX.to_le_bytes());
                }
            }
        }
    }
}
