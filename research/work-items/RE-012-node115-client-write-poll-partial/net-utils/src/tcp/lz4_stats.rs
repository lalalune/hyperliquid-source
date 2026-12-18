//! Direction and port timing registry at 0x47855c0, Linux x86-64 node #115.
use super::{Compression, Direction};
use crate::ip_semaphore::Observer;
use global_constants::AwsName;
use node115_base::bucket_guard::observer::Totals;
use parking_lot::Mutex;
use std::{collections::HashMap, sync::LazyLock, time::Instant};

// Unlike the traffic and compression maps, the timing key omits the peer.
// 0x4767489 hashes direction as a word, then port as two bytes.
#[derive(Clone, Copy, Debug, Hash, Eq)]
#[repr(C)]
struct Key(Direction, u16);

// A derived comparison on this layout tests the port first. The probe
// at 0x47856b0 skips the port comparison on a direction mismatch.
impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0 && self.1 == other.1
    }
}

static TIMINGS: LazyLock<Mutex<HashMap<Key, Observer>>> = LazyLock::new(Default::default);

/// Sampled codec latency. The two settings are independent of the byte ratio.
/// The node does not read either setting in the traced counting path.
#[derive(Debug, Clone, PartialEq)]
pub struct CompressionTiming {
    pub name: String,
    pub primary_seconds: f64,
    pub secondary_seconds: f64,
    pub day: Totals,
    /// Weighted count and actual samples in the last completed interval.
    pub last_window: Option<(u64, u64)>,
}

// The three counter increments have already happened before 0x47855f7.
// Only a selected block reaches the lock at 0x64fdc70. Keep the guard
// through the update, including the first sample of a new observer.
#[inline(always)]
pub(super) fn observe(
    compression: &Compression,
    seconds: f64,
    sample: impl FnOnce(std::num::NonZeroUsize) -> bool,
) {
    if !sample(std::num::NonZeroUsize::new(50).unwrap()) {
        return;
    }
    let mut timings = TIMINGS.lock();
    let lz4_observer = timings
        .entry(Key(compression.direction, compression.port))
        .or_insert_with(|| {
            let name = format!(
                "tcp_lz4/{}_{}",
                compression.direction.as_str(),
                compression.port
            );
            let primary = match compression.port {
                4002 | 4004 => 0.05,
                _ => 0.001,
            };
            // On this path the flag at +0x25c precedes the option stores.
            Observer::new(true, &name, primary)
                .with_sampling()
                .with_secondary(0.5)
        });
    // Caller at 0x47858c4, with the Location at 0x64976d0.
    lz4_observer.record(1, seconds);
}

/// Inspect the shared direction/port entry without creating it or draining
/// byte counters. Supply the resolved configuration name to apply the factor
/// at 0x4671d0 without loading the node's home directory.
pub fn compression_timing(
    direction: Direction,
    port: u16,
    aws: AwsName,
) -> Option<CompressionTiming> {
    TIMINGS
        .lock()
        .get(&Key(direction, port))
        .map(|t| CompressionTiming {
            name: t.name.clone(),
            primary_seconds: t.primary_input * aws.rodata_4671d0_f64(),
            secondary_seconds: t.secondary.expect("LZ4 observer has a secondary setting"),
            day: t.day,
            last_window: t.last_window,
        })
}

pub(super) fn elapsed(start: Instant, end: Instant) -> f64 {
    // A backwards reading takes the zero arm at 0x2b7a62a. A Duration
    // cannot reach the +infinity guard at 0x2b7a678.
    end.checked_duration_since(start)
        .map_or(0.0, |d| d.subsec_nanos() as f64 / 1e9 + d.as_secs() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Direction::{In, Out};
    use std::time::Duration;

    fn counters(direction: Direction, port: u16) -> Compression {
        Compression {
            direction,
            port,
            raw: Default::default(),
            encoded: Default::default(),
            blocks: Default::default(),
        }
    }

    #[test]
    fn elapsed_seconds_handle_reversal_and_subseconds() {
        let t = Instant::now();
        let end = t + Duration::new(3, 125_000_000);
        assert_eq!(elapsed(t, end), 3.125);
        assert_eq!(elapsed(t, t), 0.0);
        assert_eq!(elapsed(end, t), 0.0);
        assert_eq!(elapsed(t, t + Duration::from_nanos(1)), 1e-9);
    }

    #[test]
    fn key_bytes_and_hash_exclude_peer() {
        use std::hash::{Hash, Hasher};
        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);
        impl Hasher for Writes {
            fn write(&mut self, bytes: &[u8]) {
                self.0.push(bytes.to_vec());
            }
            fn finish(&self) -> u64 {
                unreachable!()
            }
        }

        assert_eq!(size_of::<Key>(), 4);
        assert_eq!(std::mem::offset_of!(Key, 0), 0);
        assert_eq!(std::mem::offset_of!(Key, 1), 2);
        for (direction, tag) in [(In, 0u64), (Out, 1)] {
            let mut h = Writes::default();
            Key(direction, 4002).hash(&mut h);
            assert_eq!(h.0, [tag.to_le_bytes().to_vec(), vec![0xa2, 0x0f]]);
        }
    }

    #[test]
    fn special_ports_scale_the_primary_setting_only() {
        for (port, seconds) in [
            (0, 0.001),
            (4001, 0.001),
            (4002, 0.05),
            (4003, 0.001),
            (4004, 0.05),
            (4005, 0.001),
            (u16::MAX, 0.001),
        ] {
            observe(&counters(Out, port), 0.0, |_| true);
            for (aws, factor) in [(AwsName::NvMainnet, 1.0), (AwsName::NvTestnet, 5.0)] {
                let state = compression_timing(Out, port, aws).unwrap();
                assert_eq!(state.primary_seconds, seconds * factor);
                assert_eq!(state.secondary_seconds, 0.5);
                assert_eq!(state.name, format!("tcp_lz4/out_{port}"));
                assert_eq!(
                    state.day,
                    Totals {
                        count: 50,
                        calls: 1,
                        sum: 0.0
                    }
                );
                assert_eq!(state.last_window, None);
            }
        }
    }

    #[test]
    fn only_selected_words_create_entries_and_direction_partitions_the_map() {
        let port = 49539;
        let draw_word = |word: usize| {
            move |divisor: std::num::NonZeroUsize| {
                assert_eq!(divisor.get(), 50);
                word % divisor.get() == 0
            }
        };
        let snapshot = |direction, port| compression_timing(direction, port, AwsName::NvMainnet);
        for draw in [1, 49, 51, usize::MAX, 1usize << 32] {
            observe(&counters(In, port), 0.25, draw_word(draw));
        }
        assert_eq!(snapshot(In, port), None);
        observe(&counters(In, port), 0.25, draw_word(0));
        let state = snapshot(In, port).unwrap();
        assert_eq!(
            state.day,
            Totals {
                count: 50,
                calls: 1,
                sum: 12.5
            }
        );
        assert_eq!(state.name, "tcp_lz4/in_49539");
        assert_eq!(snapshot(Out, port), None);
        assert_eq!(snapshot(In, port + 1), None);
        observe(&counters(Out, port), 0.5, draw_word(50));
        assert_eq!(snapshot(Out, port).unwrap().day.sum, 25.0);
        assert_eq!(snapshot(In, port).unwrap(), state);
    }

    #[test]
    fn registry_growth_preserves_the_first_observer() {
        let port = 21015;
        observe(&counters(In, port), 0.125, |_| true);
        for next in port + 1..=port + 256 {
            observe(&counters(In, next), 0.25, |_| true);
        }
        observe(&counters(In, port), 0.375, |_| true);
        let map = TIMINGS.lock();
        assert_eq!(size_of::<(Key, Observer)>(), 0x268);
        assert_eq!(std::mem::offset_of!((Key, Observer), 1), 8);
        assert_eq!(
            map[&Key(In, port)].day,
            Totals {
                count: 100,
                calls: 2,
                sum: 25.0
            }
        );
        assert_eq!(map[&Key(In, port + 256)].day.calls, 1);
    }
}
