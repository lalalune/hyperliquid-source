use super::*;
use node115_base::time::NaiveDateTime;
use std::{
    collections::VecDeque,
    mem::{offset_of, size_of},
};

fn state(period: u64) -> Rate {
    Rate {
        value: Some(1.25),
        map: L1Map::new(),
        period: NonZeroU64::new(period).unwrap(),
        last: 51,
    }
}

fn stamp(s: &str) -> Sample {
    Sample(s.parse().unwrap())
}

fn row(n: u8, time: Sample) -> Row {
    (Address([n; 20]), (f64::from(n) / 10.0, time))
}

#[test]
fn state_and_result_layout() {
    assert_eq!(
        (
            offset_of!(Rate, map),
            offset_of!(Rate, period),
            offset_of!(Rate, last)
        ),
        (16, 48, 56)
    );
    assert_eq!(
        (
            size_of::<Vote>(),
            size_of::<Row>(),
            size_of::<(Vec<Row>, Vec<Row>)>()
        ),
        (24, 48, 48)
    );
    let rate = state(1);
    let now = Sample(Default::default());
    assert_eq!(partition_rate(&rate, now), (vec![], vec![]));
}

#[test]
fn strict_fractional_cutoff_preserves_payload_bits() {
    let t = stamp("2025-10-29T23:59:59");
    let mut rate = state(1250);
    let key = Address([8; 20]);
    let bits = 0x7ff8_0000_1234_5678;
    rate.map.insert(key, (f64::from_bits(bits), t));
    for (when, kept) in [
        ("2025-10-30T00:00:00.374999999", true),
        ("2025-10-30T00:00:00.375", false),
        ("2025-10-30T00:00:00.375000001", false),
    ] {
        let (current, expired) = partition_rate(&rate, stamp(when));
        assert_eq!(
            (current.len(), expired.len()),
            (kept as usize, (!kept) as usize)
        );
        let (addr, (value, time)) = current.into_iter().chain(expired).next().unwrap();
        assert_eq!((addr, value.to_bits(), time), (key, bits, t));
    }
}

#[test]
fn wrapped_ring_and_promoted_tree_preserve_traversal_order() {
    let t = Sample(Default::default());
    let entry = |i| row(i, if i % 3 == 0 { t } else { t + 0.125 });
    for tree in [false, true] {
        let mut rate = state(1000);
        let limit = if tree {
            for i in (4..84).rev() {
                let (k, v) = entry(i);
                rate.map.insert(k, v);
            }
            assert!(matches!(rate.map, L1Map::Large(_)));
            84
        } else {
            let mut ring: VecDeque<Row> = (0..8).map(entry).collect();
            ring.drain(..4);
            ring.extend((8..12).map(entry));
            assert!(!ring.as_slices().1.is_empty());
            rate.map = L1Map::Small(ring);
            12
        };
        let original = rate.map.clone();
        let expected: (Vec<_>, Vec<_>) = (4..limit)
            .map(entry)
            .partition(|(addr, _)| addr.0[0] % 3 != 0);
        assert_eq!(partition_rate(&rate, t + 1.1), expected);
        assert_eq!(rate.map, original);
        assert_eq!(
            (rate.value, rate.period.get(), rate.last),
            (Some(1.25), 1000, 51)
        );
    }
}

#[test]
fn minimum_and_maximum_period_and_calendar_saturation() {
    let epoch = stamp("1970-01-01T00:00:00");
    let max = Sample(NaiveDateTime::MAX);
    for (period, when, expected) in [
        (1, stamp("1970-01-01T00:00:00.001099999"), true),
        (1, stamp("1970-01-01T00:00:00.0011"), false),
        (u64::MAX, stamp("2262-04-11T23:47:16.854775806"), true),
        (u64::MAX, stamp("2262-04-11T23:47:16.854775807"), false),
    ] {
        let mut rate = state(period);
        rate.map.insert(Address([1; 20]), (-0.0, epoch));
        rate.map.insert(Address([2; 20]), (8.0, max));
        let (current, expired) = partition_rate(&rate, when);
        assert_eq!(
            (current.len(), expired.len()),
            (1 + expected as usize, (!expected) as usize)
        );
        assert_eq!(current.last().unwrap().0, Address([2; 20]));
        assert_eq!(partition_rate(&rate, max).1.len(), 2);
    }
}
