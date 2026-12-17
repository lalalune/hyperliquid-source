//! Per-port LZ4 operation timing in node #115 (0x47855c0).
use super::Direction;
use global_constants::AwsName;
use node115_base::{
    bucket_guard::observer::{ObserverStats, Totals},
    time::utc_now,
};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::LazyLock, time::Instant};

// Unlike the traffic and compression maps, the timing key omits the peer.
// 0x4767489 hashes direction as a word, then port as two bytes.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
struct Key(Direction, u16);

struct Timing {
    name: String,
    primary: f64,
    stats: ObserverStats,
    last_window: Option<(u64, u64)>,
}

static TIMINGS: LazyLock<Mutex<HashMap<Key, Timing>>> = LazyLock::new(Default::default);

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
        .map(|t| t.snapshot(aws))
}

impl Timing {
    fn new(Key(direction, port): Key, mut clock: impl FnMut() -> chrono::NaiveDateTime) -> Self {
        let name = format!("tcp_lz4/{}_{port}", direction.as_str());
        let primary = match port {
            4002 | 4004 => 0.05,
            _ => 0.001,
        };
        // The caller at 0x47857ac sets +0x25c after construction. This
        // weights each selected observation by 50 but keeps one sample.
        Self {
            name,
            primary,
            stats: ObserverStats::new(clock(), clock().date(), true),
            last_window: None,
        }
    }

    fn snapshot(&self, aws: AwsName) -> CompressionTiming {
        CompressionTiming {
            name: self.name.clone(),
            primary_seconds: self.primary * aws.rodata_4671d0_f64(),
            secondary_seconds: 0.5,
            day: self.stats.day_totals(),
            last_window: self.last_window,
        }
    }

    fn record(&mut self, seconds: f64, clock: impl FnOnce() -> chrono::NaiveDateTime) {
        if let Some(report) = self.stats.record(1, seconds, clock) {
            self.last_window = Some((report.window.count, report.window.calls));
        }
    }
}

pub(super) fn elapsed(start: Instant, end: Instant) -> f64 {
    // A backwards reading takes the zero arm at 0x2b7a62a. A Duration
    // cannot reach the +infinity guard at 0x2b7a678.
    end.checked_duration_since(start)
        .map_or(0.0, |d| d.subsec_nanos() as f64 / 1e9 + d.as_secs() as f64)
}

#[inline(always)]
pub(super) fn observe(
    direction: Direction,
    port: u16,
    seconds: f64,
    sample: impl FnOnce(std::num::NonZeroUsize) -> bool,
) {
    if !sample(std::num::NonZeroUsize::new(50).unwrap()) {
        return;
    }
    let key = Key(direction, port);
    TIMINGS
        .lock()
        .entry(key)
        .or_insert_with(|| Timing::new(key, utc_now))
        .record(seconds, utc_now);
}

#[cfg(test)]
mod tests {
    use super::*;
    use Direction::{In, Out};
    use chrono::{NaiveDate, TimeDelta};
    use std::time::Duration;

    fn epoch() -> chrono::NaiveDateTime {
        NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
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
            let t = Timing::new(Key(Out, port), epoch);
            for (aws, factor) in [(AwsName::NvMainnet, 1.0), (AwsName::NvTestnet, 5.0)] {
                let state = t.snapshot(aws);
                assert_eq!(state.primary_seconds, seconds * factor);
                assert_eq!(state.secondary_seconds, 0.5);
                assert_eq!(state.name, format!("tcp_lz4/out_{port}"));
                assert_eq!(state.day, Totals::default());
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
            observe(In, port, 0.25, draw_word(draw));
        }
        assert_eq!(snapshot(In, port), None);
        observe(In, port, 0.25, draw_word(0));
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
        observe(Out, port, 0.5, draw_word(50));
        assert_eq!(snapshot(Out, port).unwrap().day.sum, 25.0);
        assert_eq!(snapshot(In, port).unwrap(), state);
    }

    #[test]
    fn weighted_counts_keep_single_samples_and_strict_window_cutoff() {
        let mut clocks = 0;
        let mut t = Timing::new(Key(In, 4002), || {
            clocks += 1;
            epoch()
        });
        assert_eq!(clocks, 2);
        t.record(0.5, epoch);
        let deadline = epoch() + TimeDelta::seconds(30);
        t.record(0.25, || deadline);
        assert_eq!(t.last_window, None);
        t.record(0.0, || deadline + TimeDelta::nanoseconds(1));
        assert_eq!(t.last_window, Some((150, 3)));
        assert_eq!(
            t.stats.day_totals(),
            Totals {
                count: 150,
                calls: 3,
                sum: 37.5
            }
        );
        t.record(0.125, || epoch() + TimeDelta::days(1));
        assert_eq!(t.last_window, Some((50, 1)));
        assert_eq!(
            t.stats.day_totals(),
            Totals {
                count: 50,
                calls: 1,
                sum: 6.25
            }
        );
    }
}
