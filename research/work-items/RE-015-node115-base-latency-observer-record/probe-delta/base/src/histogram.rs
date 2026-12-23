use crate::records::Writer;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta, Utc};
use serde::Serialize;
use std::collections::VecDeque;
use std::num::FpCategory;

fn stamp<S: serde::Serializer>(time: &NaiveDateTime, to: S) -> Result<S::Ok, S::Error> {
    to.collect_str(&format_args!("{time:?}"))
}

#[derive(Serialize)]
pub struct Sample {
    #[serde(serialize_with = "stamp")]
    time: NaiveDateTime,
    n: u64,
    n_orig: u64,
    median: f64,
    mean: f64,
    p95: f64,
    max: f64,
    work_frac: Option<f64>,
}

#[derive(Serialize)]
pub struct Stats {
    #[serde(serialize_with = "stamp")]
    time: NaiveDateTime,
    total_n: u64,
    total_mean: f64,
    n_buffer: u64,
    work_frac: Option<f64>,
    mean: f64,
    med: f64,
    p90: f64,
    p95: f64,
    max: f64,
    std_dev: f64,
    bucket_mean: Option<f64>,
    bucket_work_frac: Option<f64>,
    bucket_n: Option<u64>,
    bucket_n_orig: Option<u64>,
    is_subsampled: bool,
}

#[derive(Default, Clone, Copy)]
struct Totals {
    count: u64,
    calls: u64,
    sum: f64,
}

fn clean(x: f64) -> f64 {
    match x.classify() {
        FpCategory::Nan | FpCategory::Infinite => 0.0,
        _ if x < 0.0 => 0.0,
        _ => x,
    }
}

impl Totals {
    fn add(&mut self, count: u64, product: f64) {
        self.count = self.count.saturating_add(count);
        self.calls = self.calls.saturating_add(1);
        let sum = self.sum + product;
        self.sum = if sum.is_infinite() { u64::MAX as f64 } else { clean(sum) };
    }
}

fn nonneg(sum: f64) -> Option<f64> {
    if !sum.is_finite() {
        None
    } else if sum < 0.0 && sum > -1e-15 {
        Some(0.0)
    } else if sum < 0.0 {
        None
    } else {
        Some(sum)
    }
}

fn seconds(delta: TimeDelta) -> f64 {
    let value = (delta.num_seconds() as f64 + delta.subsec_nanos() as f64 / 1e9).max(0.0);
    if value.is_finite() { value } else { 0.0 }
}

#[inline]
fn window_end(start: NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let nanos = crate::metrics::duration_from_seconds(seconds).as_nanos().min(i64::MAX as u128) as i64;
    start.checked_add_signed(TimeDelta::nanoseconds(nanos)).unwrap_or(NaiveDateTime::MAX)
}

/// 0x1570f30.
#[inline(never)]
pub fn deadline(start: NaiveDateTime, seconds: f64) -> NaiveDateTime {
    let nanos = crate::metrics::duration_from_seconds(seconds).as_nanos().min(i64::MAX as u128) as i64;
    start.checked_add_signed(TimeDelta::nanoseconds(nanos)).unwrap_or(NaiveDateTime::MAX)
}

fn key(v: &f64) -> u64 {
    let bits = v.to_bits();
    if v.is_sign_negative() { !bits } else { bits | (1 << 63) }
}

/// 0x260 bytes.
pub struct Histogram {
    name: String,
    last: Option<(u64, u64)>,
    recent: VecDeque<f64>,
    samples: Vec<f64>,
    pending: Totals,
    max: f64,
    stats_writer: Option<Writer>,
    sample_writer: Option<Writer>,
    limit: usize,
    day: Totals,
    extra: u64,
    interval: f64,
    window_start: Option<NaiveDateTime>,
    retain: usize,
    date: NaiveDate,
    day_start: NaiveDateTime,
    last_report: NaiveDateTime,
    scaled: bool,
}

impl Histogram {
    /// 0x1547530.
    #[inline(never)]
    pub fn observe(&mut self, value: f64, count: u64) {
        if count == 0 {
            return;
        }
        let now = Utc::now().naive_utc();
        if self.date != now.date() {
            self.day = Totals::default();
            self.recent.clear();
            self.date = now.date();
            self.day_start = now;
        }
        let count = if self.scaled { count.saturating_mul(50) } else { count };
        let product = clean(count as f64 * value);
        self.day.add(count, product);
        self.recent.push_front(value);
        self.recent.truncate(self.limit);
        self.pending.add(count, product);
        if self.samples.len() < self.limit {
            self.samples.push(value);
        }
        self.max = if self.max > value { self.max } else { value };
        if let Some(start) = self.window_start {
            if now <= window_end(start, self.interval) {
                return;
            }
        }
        self.window_start = Some(now);
        let samples = std::mem::take(&mut self.samples);
        let totals = std::mem::take(&mut self.pending);
        let max = std::mem::replace(&mut self.max, 0.0);
        let sample = 'b: {
        let mut samples = samples;
        let mut sample = None;
        if let (true, Some(sum)) = (totals.count != 0, nonneg(totals.sum)) {
            let mean = sum / totals.count as f64;
            if mean.is_finite() {
                samples.sort_by_key(key);
                let n = samples.len();
                let median = samples.get(n.saturating_mul(50) / 100).copied();
                let p95 = samples.get(n.saturating_mul(95) / 100).copied();
                drop(samples);
                let elapsed = seconds(now - self.last_report);
                let work_frac = if elapsed < 1e-15 { None } else { Some(totals.sum / elapsed) };
                if let (Some(median), Some(p95)) = (median, p95) {
                    sample = Some(Sample { time: now, n: totals.count, n_orig: totals.calls, median, mean, p95, max, work_frac });
                }
            }
        }
        break 'b sample;
        };
        if let Some(sample) = &sample {
            self.last = Some((sample.n, sample.n_orig));
            if let Some(writer) = &mut self.sample_writer {
                writer.write(now, &sample);
            }
        }
        if let (true, Some(day_sum), true) = (self.recent.len() >= 10, nonneg(self.day.sum), self.day.count != 0) {
            let total_mean = day_sum / self.day.count as f64;
            if total_mean.is_finite() {
                let mut v: Vec<f64> = collect(&self.recent);
                v.sort_by_key(key);
                let n = v.len();
                let i50 = n.saturating_mul(50) / 100;
                let i90 = n.saturating_mul(90) / 100;
                let i95 = n.saturating_mul(95) / 100;
                let elapsed = seconds(now - self.day_start);
                if n >= 2 {
                    let mean = v.iter().sum::<f64>() / n as f64;
                    let squares = v.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>();
                    if squares.is_finite() {
                        let work_frac = if elapsed < 1e-15 { None } else { Some(total_mean * self.day.count as f64 / elapsed) };
                        if let (Some(&med), Some(&p90), Some(&p95)) = (v.get(i50), v.get(i90), v.get(i95)) {
                            if n > self.retain {
                                std::hint::black_box(deadline(self.day_start, 600.0));
                            }
                            let stats = Stats {
                                time: now,
                                total_n: self.day.count,
                                total_mean,
                                n_buffer: n as u64,
                                work_frac,
                                mean,
                                med,
                                p90,
                                p95,
                                max: v[n - 1],
                                std_dev: (squares / (n - 1) as f64).sqrt(),
                                bucket_mean: sample.as_ref().map(|s| s.mean),
                                bucket_work_frac: sample.as_ref().and_then(|s| s.work_frac),
                                bucket_n: sample.as_ref().map(|s| s.n),
                                bucket_n_orig: sample.as_ref().map(|s| s.n_orig),
                                is_subsampled: self.scaled,
                            };
                            if let Some(writer) = &mut self.stats_writer {
                                writer.write(now, &stats);
                            }
                        }
                    }
                }
            }
        }
        self.last_report = now;
    }
}

#[inline(never)]
fn collect(recent: &VecDeque<f64>) -> Vec<f64> {
    recent.iter().copied().collect()
}

/// A second user of the deque collect in this unit.
#[inline(never)]
pub fn recent_copy(h: &Histogram) -> Vec<f64> {
    h.recent.iter().copied().collect()
}
