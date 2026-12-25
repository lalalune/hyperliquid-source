//! Boundary of the public tokio-metrics 0.4 task monitor (MIT): the sample with its field order, the difference of
//! two samples and the mean. Names follow the public documentation of the crate. Reading the raw counters is a
//! placeholder. The iterator has a type parameter so that it is compiled in the crate that uses it. MIT.
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

/// 0xb0 bytes with the maximum idle time at +0x58, as in the node; the other fields are placeholders.
#[repr(C)]
pub struct RawMetrics { counts: [AtomicU64; 11], max_idle: AtomicU64, nanos: [AtomicU64; 10] }

pub struct TaskMonitor { raw: Arc<RawMetrics> }

#[derive(Clone, Copy)]
pub struct TaskMetrics {
    pub instrumented_count: u64,
    pub dropped_count: u64,
    pub first_poll_count: u64,
    pub total_first_poll_delay: Duration,
    pub total_idled_count: u64,
    pub total_idle_duration: Duration,
    pub max_idle_duration: Duration,
    pub total_scheduled_count: u64,
    pub total_scheduled_duration: Duration,
    pub total_poll_count: u64,
    pub total_poll_duration: Duration,
    pub total_fast_poll_count: u64,
    pub total_fast_poll_duration: Duration,
    pub total_slow_poll_count: u64,
    pub total_slow_poll_duration: Duration,
    pub total_short_delay_count: u64,
    pub total_long_delay_count: u64,
    pub total_short_delay_duration: Duration,
    pub total_long_delay_duration: Duration,
}

pub struct Intervals<T = ()> { mark: std::marker::PhantomData<T>, raw: Arc<RawMetrics>, previous: Option<TaskMetrics> }

impl TaskMonitor {
    pub fn new() -> Self { TaskMonitor { raw: Arc::new(RawMetrics { counts: std::array::from_fn(|_| AtomicU64::new(black_box(0))), max_idle: AtomicU64::new(0), nanos: std::array::from_fn(|_| AtomicU64::new(black_box(0))) }) } }
    pub fn intervals(&self) -> Intervals { Intervals { mark: std::marker::PhantomData, raw: self.raw.clone(), previous: None } }
}

impl<T> Intervals<T> {
    fn probe(&mut self) -> TaskMetrics {
        let latest = self.raw.metrics();
        let max_idle_duration = self.raw.take_max_idle_duration();
        let next = if let Some(previous) = self.previous {
            TaskMetrics {
                instrumented_count: latest.instrumented_count.wrapping_sub(previous.instrumented_count),
                dropped_count: latest.dropped_count.wrapping_sub(previous.dropped_count),
                total_poll_count: latest.total_poll_count.wrapping_sub(previous.total_poll_count),
                total_poll_duration: since(latest.total_poll_duration, previous.total_poll_duration),
                first_poll_count: latest.first_poll_count.wrapping_sub(previous.first_poll_count),
                total_idled_count: latest.total_idled_count.wrapping_sub(previous.total_idled_count),
                total_scheduled_count: latest.total_scheduled_count.wrapping_sub(previous.total_scheduled_count),
                total_fast_poll_count: latest.total_fast_poll_count.wrapping_sub(previous.total_fast_poll_count),
                total_short_delay_count: latest.total_short_delay_count.wrapping_sub(previous.total_short_delay_count),
                total_slow_poll_count: latest.total_slow_poll_count.wrapping_sub(previous.total_slow_poll_count),
                total_long_delay_count: latest.total_long_delay_count.wrapping_sub(previous.total_long_delay_count),
                total_first_poll_delay: since(latest.total_first_poll_delay, previous.total_first_poll_delay),
                max_idle_duration,
                total_idle_duration: since(latest.total_idle_duration, previous.total_idle_duration),
                total_scheduled_duration: since(latest.total_scheduled_duration, previous.total_scheduled_duration),
                total_fast_poll_duration: since(latest.total_fast_poll_duration, previous.total_fast_poll_duration),
                total_short_delay_duration: since(latest.total_short_delay_duration, previous.total_short_delay_duration),
                total_slow_poll_duration: since(latest.total_slow_poll_duration, previous.total_slow_poll_duration),
                total_long_delay_duration: since(latest.total_long_delay_duration, previous.total_long_delay_duration),
            }
        } else {
            latest
        };
        self.previous = Some(latest);
        next
    }
}

impl<T> Iterator for Intervals<T> {
    type Item = TaskMetrics;
    fn next(&mut self) -> Option<TaskMetrics> {
        Some(self.probe())
    }
}

#[inline(always)]
fn since(latest: Duration, previous: Duration) -> Duration {
    Duration::from_nanos(to_nanos(latest).wrapping_sub(to_nanos(previous)))
}

impl RawMetrics {
    fn take_max_idle_duration(&self) -> Duration {
        Duration::from_nanos(self.max_idle.swap(0, SeqCst))
    }

    #[inline(never)]
    fn metrics(&self) -> TaskMetrics {
        TaskMetrics {
            instrumented_count: self.counts[0].load(SeqCst),
            dropped_count: self.counts[1].load(SeqCst),
            total_poll_count: self.counts[2].load(SeqCst),
            total_poll_duration: Duration::from_nanos(self.nanos[8].load(SeqCst)),
            first_poll_count: self.counts[4].load(SeqCst),
            total_idled_count: self.counts[5].load(SeqCst),
            total_scheduled_count: self.counts[6].load(SeqCst),
            total_fast_poll_count: self.counts[7].load(SeqCst),
            total_short_delay_count: self.counts[8].load(SeqCst),
            total_slow_poll_count: self.counts[9].load(SeqCst),
            total_long_delay_count: self.counts[10].load(SeqCst),
            total_first_poll_delay: Duration::from_nanos(self.nanos[0].load(SeqCst)),
            max_idle_duration: Duration::from_nanos(self.nanos[1].load(SeqCst)),
            total_idle_duration: Duration::from_nanos(self.nanos[2].load(SeqCst)),
            total_scheduled_duration: Duration::from_nanos(self.nanos[3].load(SeqCst)),
            total_fast_poll_duration: Duration::from_nanos(self.nanos[4].load(SeqCst)),
            total_short_delay_duration: Duration::from_nanos(self.nanos[5].load(SeqCst)),
            total_slow_poll_duration: Duration::from_nanos(self.nanos[6].load(SeqCst)),
            total_long_delay_duration: Duration::from_nanos(self.nanos[7].load(SeqCst)),
        }
    }
}

impl TaskMetrics {
    pub fn mean_scheduled_duration(&self) -> Duration { mean(self.total_scheduled_duration, self.total_scheduled_count) }
}

#[inline(always)]
fn mean(d: Duration, count: u64) -> Duration {
    if let Some(quotient) = to_nanos(d).checked_div(count) { Duration::from_nanos(quotient) } else { Duration::ZERO }
}

#[inline(always)]
fn to_nanos(d: Duration) -> u64 {
    d.as_secs().wrapping_mul(1_000_000_000).wrapping_add(d.subsec_nanos() as u64)
}
