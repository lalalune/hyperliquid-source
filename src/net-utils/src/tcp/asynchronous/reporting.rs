//! Snapshot transforms reached by the node #115 TCP reporting tasks.
//! The optional TCP reporting tasks use these same snapshot operations.

use super::{Key, LZ4, RegistryKey, Relaxed, sample_traffic};

/// The traffic logger sorts by descending rate after releasing the map lock
/// (0x4781cb7..0x4781dfa). The unsigned key orders all IEEE 754 bit patterns.
pub fn traffic_report() -> Vec<(Key, f64)> {
    let mut rows = sample_traffic();
    sort_traffic(&mut rows);
    rows
}

fn sort_traffic(rows: &mut [(Key, f64)]) {
    rows.sort_by_key(|(_, rate)| {
        let bits = rate.to_bits();
        if rate.is_sign_negative() {
            bits
        } else {
            bits ^ (i64::MAX as u64)
        }
    });
}

/// One nonempty interval. The ratio includes the LZ4 size field.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompressionSample {
    pub raw: u64,
    pub blocks: u64,
    pub ratio: f64,
}

/// Drain one reporting interval across all streams (0x47852ce..0x47853bd).
/// Each counter is swapped independently. The raw-byte denominator decides
/// whether a row is emitted, after all three values enter the totals.
pub fn sample_compression() -> (Vec<(Key, CompressionSample)>, Option<CompressionSample>) {
    let mut total_raw = 0u64;
    let mut total_encoded = 0u64;
    let mut total_blocks = 0u64;
    let rows = LZ4
        .lock()
        .iter()
        .filter_map(|(&RegistryKey(key), counters)| {
            let raw = counters.raw.swap(0, Relaxed);
            let encoded = counters.encoded.swap(0, Relaxed);
            let blocks = counters.blocks.swap(0, Relaxed);
            total_raw = total_raw.saturating_add(raw);
            total_encoded = total_encoded.saturating_add(encoded);
            total_blocks = total_blocks.saturating_add(blocks);
            if raw == 0 {
                return None;
            }
            Some((
                key,
                CompressionSample {
                    raw,
                    blocks,
                    ratio: encoded as f64 / raw as f64,
                },
            ))
        })
        .collect();
    let total = (total_raw != 0).then(|| CompressionSample {
        raw: total_raw,
        blocks: total_blocks,
        ratio: total_encoded as f64 / total_raw as f64,
    });
    (rows, total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::Direction::{In, Out};
    use crate::tcp::asynchronous::{Compression, Stream};
    use std::net::Ipv4Addr;

    #[test]
    fn traffic_order_is_stable_across_the_two_sort_paths() {
        for len in [0, 1, 2, 20, 21, 52] {
            let numbers = [0.0, -0.0, 10.0, f64::INFINITY, f64::NAN, 10.0, 0.1];
            let mut rows: Vec<_> = (0..len)
                .map(|i| {
                    (
                        (Ipv4Addr::LOCALHOST, i as u16, In),
                        numbers[i % numbers.len()],
                    )
                })
                .collect();
            let mut expected = rows.clone();
            expected.sort_by(|a, b| b.1.total_cmp(&a.1));
            sort_traffic(&mut rows);
            assert!(rows.iter().zip(&expected).all(|(a, b)| a.0 == b.0));
        }
    }

    #[test]
    fn drain_counts_before_filtering_and_saturates_each_total() {
        // This drain reads every endpoint. Other tests write to the same
        // process-wide registry, including the compressed client write.
        const CHILD: &str = "NET_UTILS_DRAIN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(std::thread::current().name().unwrap())
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let ip = Ipv4Addr::new(192, 0, 2, 19);
        let observer = Stream::new((), ip, 4002);
        let a = Compression::get(In, ip, 4002);
        let b = Compression::get(Out, ip, 4002);
        let empty = Compression::get(In, ip, 4004);
        a.add_counts(12, 6);
        b.add_counts(4, 8);
        empty.add_counts(0, 5);
        let (rows, total) = sample_compression();
        assert_eq!(rows.len(), 2);
        let sample = |raw, blocks, ratio| CompressionSample { raw, blocks, ratio };
        assert!(rows.contains(&((ip, 4002, In), sample(12, 1, 0.5))));
        assert!(rows.contains(&((ip, 4002, Out), sample(4, 1, 2.0))));
        assert_eq!(total, Some(sample(16, 3, 19.0 / 16.0)));
        assert_eq!(observer.totals(In).raw, 0);
        assert_eq!(observer.totals(Out).encoded, 0);
        assert_eq!(empty.blocks.load(Relaxed), 0);
        assert_eq!(sample_compression(), (vec![], None));
        for counter in [&a.raw, &a.encoded, &a.blocks] {
            counter.store(u64::MAX, Relaxed);
        }
        b.add_counts(2, 5);
        assert_eq!(
            sample_compression().1,
            Some(sample(u64::MAX, u64::MAX, 1.0))
        );
        empty.add_counts(0, 5);
        assert_eq!(sample_compression(), (vec![], None));
        assert_eq!(empty.encoded.load(Relaxed), 0);
    }
}
