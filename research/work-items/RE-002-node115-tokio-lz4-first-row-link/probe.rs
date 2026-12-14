//! Offline reconstruction of the compression snapshot's first-row search.
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
pub enum Direction {
    In,
    Out,
}

pub type Key = (Ipv4Addr, u16, Direction);
pub struct Counters {
    pub raw: Arc<AtomicU64>,
    pub encoded: Arc<AtomicU64>,
    pub blocks: Arc<AtomicU64>,
    pub port: u16,
    pub direction: Direction,
}
pub struct Sample {
    pub raw: u64,
    pub blocks: u64,
    pub ratio: f64,
}
type Record = (Key, Sample);

#[inline(always)]
fn accumulate(a: u64, x: u64) -> u64 {
    let (sum, overflow) = a.overflowing_add(x);
    if overflow { a.saturating_add(x) } else { sum }
}

#[inline(never)]
fn first<I: Iterator<Item = (Option<Key>, u64, u64, u64)>>(iter: &mut I) -> Option<Record> {
    iter.find_map(|(key, raw, encoded, blocks)| {
        key.map(|key| {
            (
                key,
                Sample {
                    raw,
                    blocks,
                    ratio: encoded as f64 / raw as f64,
                },
            )
        })
    })
}

pub fn first_row(
    table: &HashMap<Key, Counters>,
    total_raw: &mut u64,
    total_encoded: &mut u64,
    total_blocks: &mut u64,
) -> Option<Record> {
    first(&mut table.iter().map(|(&key, counters)| {
        let raw = counters.raw.swap(0, Relaxed);
        let encoded = counters.encoded.swap(0, Relaxed);
        let blocks = counters.blocks.swap(0, Relaxed);
        *total_raw = accumulate(*total_raw, raw);
        *total_encoded = accumulate(*total_encoded, encoded);
        *total_blocks = accumulate(*total_blocks, blocks);
        let key = if raw == 0 { None } else { Some(key) };
        (key, raw, encoded, blocks)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(n: u64) -> Counters {
        Counters {
            raw: Arc::new(AtomicU64::new(n)),
            encoded: Arc::new(AtomicU64::new(8)),
            blocks: Arc::new(AtomicU64::new(1)),
            port: 1,
            direction: Direction::Out,
        }
    }

    #[test]
    fn skips_empty_intervals_and_stops_at_first_nonempty() {
        let table: HashMap<_, _> = (0..65)
            .map(|port| ((Ipv4Addr::LOCALHOST, port, Direction::Out), counts(0)))
            .collect();
        let ordered: Vec<_> = table.iter().collect();
        ordered[17].1.raw.store(4, Relaxed);
        ordered[49].1.raw.store(6, Relaxed);
        let (mut raw, mut encoded, mut blocks) = (1, 2, 3);
        let (key, sample) = first_row(&table, &mut raw, &mut encoded, &mut blocks).unwrap();
        assert!(key == *ordered[17].0);
        assert_eq!((sample.raw, sample.blocks, sample.ratio), (4, 1, 2.0));
        assert_eq!((raw, encoded, blocks), (5, 146, 21));
        for (position, (_, value)) in ordered.iter().enumerate() {
            assert_eq!(value.blocks.load(Relaxed), u64::from(position > 17));
            assert_eq!(
                value.encoded.load(Relaxed),
                if position > 17 { 8 } else { 0 }
            );
        }
        assert_eq!(ordered[49].1.raw.load(Relaxed), 6);
    }

    #[test]
    fn exhausted_iterator_and_unsigned_carry() {
        let key = (Ipv4Addr::UNSPECIFIED, 0, Direction::In);
        let (mut raw, mut encoded, mut blocks) = (1, u64::MAX - 7, u64::MAX);
        let mut table = HashMap::new();
        assert!(first_row(&table, &mut raw, &mut encoded, &mut blocks).is_none());
        assert_eq!((raw, encoded, blocks), (1, u64::MAX - 7, u64::MAX));
        table.insert(key, counts(0));
        assert!(first_row(&table, &mut raw, &mut encoded, &mut blocks).is_none());
        assert_eq!((raw, encoded, blocks), (1, u64::MAX, u64::MAX));
        table.insert(key, counts(u64::MAX));
        let (_, sample) = first_row(&table, &mut raw, &mut encoded, &mut blocks).unwrap();
        assert_eq!(sample.raw, u64::MAX);
        assert_eq!(sample.ratio, 8.0 / (u64::MAX as f64));
        assert_eq!((raw, encoded, blocks), (u64::MAX, u64::MAX, u64::MAX));
    }
}
