//! Offline probe of the compression snapshot layout seen in node #115.
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
    // Retaining both results reproduces the two observed conditional moves.
    let (sum, overflow) = a.overflowing_add(x);
    if overflow { a.saturating_add(x) } else { sum }
}

pub fn drain(
    table: &HashMap<Key, Counters>,
    total_raw: &mut u64,
    total_encoded: &mut u64,
    total_blocks: &mut u64,
) -> Vec<Record> {
    table
        .iter()
        .map(|(&key, counters)| {
            let raw = counters.raw.swap(0, Relaxed);
            let encoded = counters.encoded.swap(0, Relaxed);
            let blocks = counters.blocks.swap(0, Relaxed);
            *total_raw = accumulate(*total_raw, raw);
            *total_encoded = accumulate(*total_encoded, encoded);
            *total_blocks = accumulate(*total_blocks, blocks);
            let key = if raw == 0 { None } else { Some(key) };
            (key, raw, encoded, blocks)
        })
        .filter_map(|(key, raw, encoded, blocks)| {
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
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(raw: u64, encoded: u64, blocks: u64) -> Counters {
        Counters {
            raw: Arc::new(AtomicU64::new(raw)),
            encoded: Arc::new(AtomicU64::new(encoded)),
            blocks: Arc::new(AtomicU64::new(blocks)),
            port: 0,
            direction: Direction::In,
        }
    }

    #[test]
    fn carry_boundary() {
        for base in [0, 1, 1 << 63, u64::MAX - 1, u64::MAX] {
            for delta in [0, 1, 1 << 63, u64::MAX - 1, u64::MAX] {
                let expected = (base as u128 + delta as u128).min(u64::MAX as u128);
                assert_eq!(accumulate(base, delta), expected as u64);
            }
        }
    }

    #[test]
    fn drain_includes_empty_intervals_in_totals() {
        let key = (Ipv4Addr::LOCALHOST, u16::MAX, Direction::Out);
        let empty = (Ipv4Addr::UNSPECIFIED, 0, Direction::In);
        let table = HashMap::from([(key, counts(8, 12, 3)), (empty, counts(0, 4, 5))]);
        let (mut raw, mut encoded, mut blocks) = (0, 0, 0);
        let rows = drain(&table, &mut raw, &mut encoded, &mut blocks);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].0 == key);
        assert_eq!(rows[0].1.raw, 8);
        assert_eq!(rows[0].1.blocks, 3);
        assert_eq!(rows[0].1.ratio, 1.5);
        assert_eq!((raw, encoded, blocks), (8, 16, 8));
        assert!(drain(&table, &mut raw, &mut encoded, &mut blocks).is_empty());
        assert_eq!((raw, encoded, blocks), (8, 16, 8));
    }

    #[test]
    fn grow_and_saturate() {
        let table = (0..65)
            .map(|port| {
                let key = (Ipv4Addr::LOCALHOST, port, Direction::In);
                (key, counts(u64::MAX, u64::MAX, u64::MAX))
            })
            .collect();
        let (mut raw, mut encoded, mut blocks) = (0, 0, 0);
        let rows = drain(&table, &mut raw, &mut encoded, &mut blocks);
        assert_eq!(rows.len(), 65);
        assert!(rows.iter().all(|(_, s)| s.ratio == 1.0));
        assert_eq!((raw, encoded, blocks), (u64::MAX, u64::MAX, u64::MAX));
    }
}
