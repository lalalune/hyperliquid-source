//! Aggregation inside the shared observer (node #115 0x1547530).
//! Callers supply the UTC clock and handle the two optional output streams.
use crate::cadence::duration_from_seconds;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use std::collections::VecDeque;

const SAMPLE_LIMIT: usize = 2000;

/// Add a nonnegative interval using the observer's saturation rules.
/// Node #115 0x1570f30 caps the duration before checking the date range.
#[must_use]
pub fn deadline(start: &NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let start = *start;
    let nanos = duration_from_seconds(seconds)
        .as_nanos()
        .min(i64::MAX as u128) as i64;
    start
        .checked_add_signed(TimeDelta::nanoseconds(nanos))
        .unwrap_or(NaiveDateTime::MAX)
}

#[derive(Default, Debug, Copy, Clone, PartialEq)]
pub struct Totals {
    pub count: u64,
    pub calls: u64,
    pub sum: f64,
}

impl Totals {
    fn add(&mut self, count: u64, product: f64) {
        self.count = self.count.saturating_add(count);
        self.calls = self.calls.saturating_add(1);
        let sum = self.sum + product;
        // Both operands are already nonnegative and finite.
        self.sum = if sum.is_infinite() {
            u64::MAX as f64
        } else {
            sum
        };
    }
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct Window {
    pub count: u64,
    pub calls: u64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub maximum: f64,
    pub rate: Option<f64>,
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct Day {
    pub total_count: u64,
    pub total_mean: f64,
    pub rate: Option<f64>,
    pub samples: usize,
    pub mean: f64,
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub maximum: f64,
    pub std_dev: f64,
    pub scaled: bool,
}

#[derive(Debug, Copy, Clone, PartialEq)]
pub struct Report {
    pub time: NaiveDateTime,
    pub window: Window,
    pub day: Option<Day>,
}

#[derive(Default)]
struct Pending {
    samples: Vec<f64>,
    totals: Totals,
    maximum: f64,
}

/// The clock used to initialize the first interval is read separately
/// from the date used for the first reset check (0x1548bd7, 0x1548c53).
pub struct ObserverStats {
    date: NaiveDate,
    day_start: NaiveDateTime,
    window_start: NaiveDateTime,
    scaled: bool,
    recent: VecDeque<f64>,
    day: Totals,
    pending: Pending,
}

// The comparison at 0x14c72a2 sets the sign bit for nonnegative
// encodings and complements negative ones, including NaN payloads.
fn order_key(value: f64) -> u64 {
    let bits = value.to_bits();
    if value.is_sign_negative() {
        !bits
    } else {
        bits | (1 << 63)
    }
}

fn rate(sum: f64, now: NaiveDateTime, start: NaiveDateTime) -> Option<f64> {
    let elapsed = now.signed_duration_since(start);
    let seconds = elapsed.num_seconds() as f64 + f64::from(elapsed.subsec_nanos()) / 1e9;
    if !sum.is_finite() || seconds < 1e-15 {
        return None;
    }
    let value = sum / seconds;
    value.is_finite().then_some(value)
}

impl ObserverStats {
    /// Set `scaled` for the profiled lock sites. Timed buckets leave it false.
    #[must_use]
    pub fn new(start: NaiveDateTime, date: NaiveDate, scaled: bool) -> Self {
        Self {
            date,
            day_start: start,
            window_start: start,
            scaled,
            recent: VecDeque::new(),
            day: Totals::default(),
            pending: Pending::default(),
        }
    }

    #[must_use]
    pub fn day_totals(&self) -> Totals {
        self.day
    }

    /// Count weights the sums. Each accepted call contributes just one raw
    /// sample, even when its product is rejected. Zero bypasses the clock.
    pub fn record(
        &mut self,
        count: u64,
        value: f64,
        clock: impl FnOnce() -> NaiveDateTime,
    ) -> Option<Report> {
        if count == 0 {
            return None;
        }
        let now = clock();
        if self.date != now.date() {
            self.date = now.date();
            self.day_start = now;
            self.day = Totals::default();
            self.recent.clear();
        }
        let count = if self.scaled {
            count.saturating_mul(50)
        } else {
            count
        };
        let product = count as f64 * value;
        let product = if product.is_finite() && product >= 0.0 {
            product
        } else {
            0.0
        };
        self.day.add(count, product);
        self.recent.push_front(value);
        self.recent.truncate(SAMPLE_LIMIT);

        let window = &mut self.pending;
        window.totals.add(count, product);
        if window.samples.len() < SAMPLE_LIMIT {
            window.samples.push(value);
        }
        // MAXSD selects the input on ties and unordered comparisons.
        window.maximum = if window.maximum > value {
            window.maximum
        } else {
            value
        };
        if now <= deadline(&self.window_start, 30.0) {
            return None;
        }
        let start = std::mem::replace(&mut self.window_start, now);
        let Pending {
            mut samples,
            totals,
            maximum,
        } = std::mem::take(window);
        samples.sort_by_key(|&value| float_ord::FloatOrd(value));
        let window = Window {
            count: totals.count,
            calls: totals.calls,
            mean: totals.sum / totals.count as f64,
            p50: samples[50 * samples.len() / 100],
            p95: samples[95 * samples.len() / 100],
            maximum,
            rate: rate(totals.sum, now, start),
        };
        Some(Report {
            time: now,
            window,
            day: self.day_report(now),
        })
    }

    fn day_report(&self, now: NaiveDateTime) -> Option<Day> {
        if self.recent.len() < 10 {
            return None;
        }
        let total_count = self.day.count;
        let total_mean = self.day.sum / total_count as f64;
        let mut samples: Vec<_> = self.recent.iter().copied().collect();
        samples.sort_by_key(|&value| float_ord::FloatOrd(value));
        let n = samples.len();
        let mean = samples.iter().sum::<f64>() / n as f64;
        let squares = samples.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>();
        if !squares.is_finite() {
            return None;
        }
        Some(Day {
            total_count,
            total_mean,
            // 0x15483a3 reconstructs the numerator from the rounded mean.
            rate: rate(total_mean * total_count as f64, now, self.day_start),
            samples: n,
            mean,
            p50: samples[50 * n / 100],
            p90: samples[90 * n / 100],
            p95: samples[95 * n / 100],
            maximum: samples[n - 1],
            std_dev: (squares / (n - 1) as f64).sqrt(),
            scaled: self.scaled,
        })
    }
}
