//! 0x1547530: record one value in the latency observer and report when the interval has passed.
use crate::{daily_liner::DailyLiner, float_ord::FloatOrd};
use clock::{after, deadline, seconds_between, utc_now};
use chrono::{NaiveDate, NaiveDateTime};
use std::{collections::VecDeque, hint::{assert_unchecked, cold_path}, mem::offset_of, num::NonZeroUsize, sync::atomic::{compiler_fence, Ordering}};
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Rate { No, Some, All }
#[derive(Debug)]
pub struct Sample { time: NaiveDateTime, n: u64, n_orig: u64, median: f64, mean: f64, p95: f64, max: f64, work_frac: Option<f64> }
#[derive(Debug)]
pub struct Stats {
    time: NaiveDateTime, total_n: u64, total_mean: f64, n_buffer: usize, work_frac: Option<f64>, mean: f64, med: f64, p90: f64, p95: f64, max: f64, std_dev: f64,
    bucket_mean: Option<f64>, bucket_work_frac: Option<f64>, bucket_n: Option<u64>, bucket_n_orig: Option<u64>, is_subsampled: Rate,
}
#[derive(Default)]
pub struct Totals { count: u64, calls: u64, sum: f64 }
#[derive(Default)]
pub struct Window { pub samples: Vec<f64>, pub totals: Totals, pub max: f64 }
struct Every { seconds: f64, last: Option<NaiveDateTime> }
impl Every {
    fn due(&mut self, now: NaiveDateTime) -> bool {
        let due = self.last.map_or(true, |last| after(&last, self.seconds) < now);
        if due { self.last = Some(now); }
        due
    }
}
fn nonnegative(x: f64) -> f64 {
    if x.is_finite() && x >= 0.0 { x } else { 0.0 }
}
fn plus(a: u64, b: u64) -> u64 {
    let (sum, over) = a.overflowing_add(b);
    if over { a.saturating_add(b) } else { sum }
}
fn average(values: &[f64]) -> f64 { values.iter().sum::<f64>() / values.len() as f64 }
fn percentile(sorted: &Vec<f64>, p: usize) -> Option<f64> {
    let (scaled, over) = sorted.len().overflowing_mul(p);
    let scaled = if over && p > 0 { cold_path(); usize::MAX } else { scaled };
    sorted.get(scaled / 100).copied()
}
/// Sorted copy of the recent values with the percentiles 50, 90 and 95.
fn recent_percentiles(recent: &VecDeque<f64>) -> (Vec<f64>, Option<f64>, Option<f64>, Option<f64>) {
    let mut values: Vec<f64> = recent.iter().copied().collect();
    values.sort_by_key(|&x| FloatOrd(x));
    let (p50, p90, p95) = (percentile(&values, 50), percentile(&values, 90), percentile(&values, 95));
    (values, p50, p90, p95)
}
/// Percentiles 50 and 95 of the window samples; frees the vector.
fn window_percentiles(mut values: Vec<f64>) -> (Option<f64>, Option<f64>) {
    if !values.is_empty() { values.sort_by_key(|&x| FloatOrd(x)); } else { cold_path(); }
    (percentile(&values, 50), percentile(&values, 95))
}
/// `sum / by`. None if an operand or the result is unusable; a sum in (-1e-15, 0) counts as zero.
fn ratio(sum: f64, by: f64) -> Option<f64> {
    if !sum.is_finite() { return None; }
    let sum = if (sum < 0.0) & (sum > -1e-15) {
        if by < 1e-15 { return None; }
        0.0
    } else {
        if (sum < 0.0) | (by < 1e-15) { return None; }
        sum
    };
    let value = sum / by;
    value.is_finite().then_some(value)
}
/// The same rule for the two work fractions. The fences emit no instruction; they keep two exits as blocks.
fn work_fraction(sum: f64, seconds: f64) -> Option<f64> {
    let bad = !sum.is_finite();
    if bad { compiler_fence(Ordering::SeqCst); return None; }
    let sum = if (sum < 0.0) & (sum > -1e-15) {
        if seconds < 1e-15 { compiler_fence(Ordering::SeqCst); return None; }
        0.0
    } else {
        if (sum < 0.0) | (seconds < 1e-15) { return None; }
        sum
    };
    let value = sum / seconds;
    value.is_finite().then_some(value)
}
fn std_dev(values: &[f64]) -> Option<f64> {
    if values.len() < 2 { return None; }
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    let squares = values.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>();
    Some(ratio(squares, (values.len() - 1) as f64)?.sqrt())
}
impl Totals {
    pub fn add(&mut self, count: u64, product: f64) {
        let sum = self.sum + product;
        self.count = plus(self.count, count);
        self.calls = plus(self.calls, 1);
        self.sum = if sum.is_infinite() && sum.is_sign_positive() { u64::MAX as f64 } else { nonnegative(sum) };
    }
    fn mean(&self) -> Option<f64> { ratio(self.sum, self.count as f64) }
}
pub struct Observer {
    name: String,
    date: NaiveDate,
    day: Totals,
    pub capacity: NonZeroUsize,
    recent: VecDeque<f64>,
    pub window: Window,
    daily: Option<DailyLiner>,
    hourly: Option<DailyLiner>,
    primary: f64,
    mode: u8,
    report: Every,
    sampled: Rate,
    secondary: Option<f64>,
    day_start: NaiveDateTime,
    limit: usize,
    last_report: NaiveDateTime,
    last_window: Option<(u64, u64)>,
}
const _: () = {
    assert!(size_of::<Observer>() == 0x260);
    assert!(offset_of!(Observer, last_window) == 0x10 && offset_of!(Observer, recent) == 0x40 && offset_of!(Observer, window) == 0x60);
    assert!(offset_of!(Observer, daily) == 0x98 && offset_of!(Observer, hourly) == 0x148 && offset_of!(Observer, capacity) == 0x1f8);
    assert!(offset_of!(Observer, day) == 0x200 && offset_of!(Observer, report) == 0x220 && offset_of!(Observer, limit) == 0x238);
    assert!(offset_of!(Observer, date) == 0x240 && offset_of!(Observer, day_start) == 0x244 && offset_of!(Observer, last_report) == 0x250);
    assert!(offset_of!(Observer, sampled) == 0x25c);
};
/// `window.samples.len()`, read without forming the address of the vector.
fn window_len(o: &Observer) -> usize {
    // SAFETY: the vector is at 0x60 (asserted above) and rustc 1.95.0 lays it out as capacity, pointer, length.
    // That order is not guaranteed by the language. This crate is only compiled and compared, never run.
    let len = unsafe { *(o as *const Observer as *const usize).add(14) };
    unsafe { assert_unchecked(len < 1 << 60) };
    len
}
impl Observer {
    #[inline(never)]
    pub fn record(&mut self, value: f64, count: u64) {
        if count == 0 { return; }
        let now = utc_now();
        if self.date != now.date() {
            self.day = Totals::default();
            self.recent.clear();
            self.date = now.date();
            self.day_start = now;
        }
        let count = if self.sampled == Rate::Some { count.checked_mul(50).unwrap_or(u64::MAX) } else { count };
        let product = nonnegative(count as f64 * value);
        self.day.add(count, product);
        let capacity = self.capacity.get();
        self.recent.push_front(value);
        if self.recent.len() > capacity { self.recent.truncate(capacity); }
        crate::window::tally(self, count, product);
        if window_len(self) < self.capacity.get() { self.window.samples.push(value); }
        self.window.max = if self.window.max > value { self.window.max } else { value };
        if !self.report.due(now) { return; }
        let window = std::mem::take(&mut self.window);
        let sample = self.bucket(window, &now);
        if let Some(sample) = &sample {
            self.last_window = Some((sample.n, sample.n_orig));
            if let Some(liner) = &mut self.hourly { liner.write(&now, &sample); }
        }
        if let Some(stats) = self.stats(&now, sample.as_ref()) {
            if let Some(liner) = &mut self.daily { liner.write(&now, &stats); }
        }
        self.last_report = now;
    }
    fn bucket(&self, window: Window, now: &NaiveDateTime) -> Option<Sample> {
        if window.totals.count == 0 { return None; }
        let mean = window.totals.mean()?;
        let (median, p95) = window_percentiles(window.samples);
        let elapsed = seconds_between(now, self.last_report);
        let (Some(median), Some(p95)) = (median, p95) else { return None };
        Some(Sample { time: *now, n: window.totals.count, n_orig: window.totals.calls, median, mean, p95, max: window.max, work_frac: work_fraction(window.totals.sum, elapsed) })
    }
    fn stats(&self, now: &NaiveDateTime, sample: Option<&Sample>) -> Option<Stats> {
        let n = self.recent.len();
        if n < 10 { return None; }
        let total_mean = ratio(self.day.sum, self.day.count as f64)?;
        let (values, med, p90, p95) = recent_percentiles(&self.recent);
        let mean = average(&values);
        let start = self.day_start;
        let work_frac = work_fraction(total_mean * self.day.count as f64, seconds_between(now, start));
        let std_dev = std_dev(&values)?;
        let max = *values.last()?;
        let (med, p90, p95) = (med?, p90?, p95?);
        let stats = Stats {
            time: *now, total_n: self.day.count, total_mean, n_buffer: n, work_frac, mean, med, p90, p95, max, std_dev,
            bucket_mean: sample.map(|s| s.mean), bucket_work_frac: sample.and_then(|s| s.work_frac), bucket_n: sample.map(|s| s.n), bucket_n_orig: sample.map(|s| s.n_orig),
            is_subsampled: self.sampled,
        };
        if n > self.limit { deadline(&start, 600.0); }
        Some(stats)
    }
}
#[inline(never)]
pub fn keep(o: &Observer) {
    std::hint::black_box((&o.name, o.primary, o.mode, o.secondary));
    std::hint::black_box(crate::frame::frame::<Stats> as *const ()); std::hint::black_box(crate::frame::frame::<&Sample> as *const ());
    std::hint::black_box(o.recent.iter().copied().collect::<Vec<f64>>());
}
