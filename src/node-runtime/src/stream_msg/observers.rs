//! ABCI sampler construction at 0x51c9cb0, called with two driver profiles.
use super::{AbciLatencyMetric, AbciLatencySampler, AbciTimingInput, BlockTimingAux};
use global_constants::AwsName;
use node115_base::{
    bucket_guard::observer::{ObserverStats, Totals},
    daily_liner::DailyLiner,
    time::NaiveDateTime,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbciDriver {
    Fast,
    Slow,
}

/// The two settings at +0x218 and +0/+8 are stored independently.
/// The record path uses a different flag (+0x25c) for count scaling.
pub struct AbciTimingObserver {
    pub name: String,
    pub mode: bool,
    pub primary_seconds: f64,
    pub secondary_seconds: Option<f64>,
    stats: ObserverStats,
    last_counts: Option<(u64, u64)>,
}

impl AbciTimingObserver {
    pub fn day_totals(&self) -> Totals {
        self.stats.day_totals()
    }

    /// The most recently published (count, calls) pair at +0x10.
    pub fn last_window_counts(&self) -> Option<(u64, u64)> {
        self.last_counts
    }

    fn record(&mut self, seconds: f64, clock: impl FnOnce() -> NaiveDateTime) {
        if let Some(report) = self.stats.record(1, seconds, clock) {
            self.last_counts = Some((report.window.count, report.window.calls));
        }
    }
}

/// The node's block timing observers and daily JSON stream. The clock is
/// read separately for block events, each observer and the stream opener.
pub struct AbciTimingLog<C> {
    observers: [AbciTimingObserver; 3],
    output: DailyLiner,
    sampler: AbciLatencySampler,
    clock: C,
}

impl<C: FnMut() -> NaiveDateTime> AbciTimingLog<C> {
    /// Supply the resolved node home and configuration name. The random
    /// word is needed only on a collision in the daily stream registry.
    pub fn open(
        driver: AbciDriver,
        aws: AwsName,
        home: &str,
        mut clock: C,
        draw: impl FnOnce() -> u32,
    ) -> Self {
        let (prefix, secondary) = match driver {
            AbciDriver::Fast => ("node_fast", 0.35),
            AbciDriver::Slow => ("node_slow", 0.5),
        };
        let mut create = |name, mode, seconds| {
            let start = clock();
            let date = clock().date();
            AbciTimingObserver {
                name,
                mode,
                primary_seconds: seconds * aws.rodata_4671d0_f64(),
                secondary_seconds: None,
                stats: ObserverStats::new(start, date, false),
                last_counts: None,
            }
        };
        let interval = create(format!("{prefix}_block_duration"), false, 1.0);
        let backlog = create(format!("{prefix}_backlog_from_node"), true, 1.0);
        let mut apply = create(format!("{prefix}_begin_block_to_commit"), false, 0.06);
        apply.secondary_seconds = Some(secondary);
        let output = DailyLiner::open(home, &format!("{prefix}_block_times"), &mut clock, draw);
        Self {
            observers: [interval, backlog, apply],
            output,
            sampler: AbciLatencySampler::new(0),
            clock,
        }
    }

    pub fn observer(&self, metric: AbciLatencyMetric) -> &AbciTimingObserver {
        &self.observers[metric as usize]
    }

    pub fn directory(&self) -> &str {
        self.output.directory()
    }

    pub fn begin_block(&mut self) {
        self.sampler
            .begin_block_at((self.clock)(), |metric, seconds| {
                self.observers[metric as usize].record(seconds, &mut self.clock);
            });
    }

    /// All three identified callers request a backlog observation. The
    /// daily file follows the finish clock even across a backward date change.
    pub fn finish_block(&mut self, input: AbciTimingInput) -> Option<BlockTimingAux> {
        let now = (self.clock)();
        let timing = self.sampler.finish_block_at(
            input,
            now,
            true,
            |metric, seconds| self.observers[metric as usize].record(seconds, &mut self.clock),
            None,
        )?;
        self.output
            .write_line(&now, |line| serde_json::to_writer(line, &timing));
        self.output.flush();
        Some(timing)
    }
}
