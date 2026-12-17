// Named Tokio workers and their scheduling observations in node #115.
// The caller owns the output sinks and supplies a single shared observer pair.
use crate::build_mode::cached_arguments;
use crate::scheduled::{Task, wait};
use crate::supervision::{Reporter, crasher, make_reporter};
use futures_util::task::{ArcWake, AtomicWaker, waker_ref};
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use std::fmt::Arguments;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tracing::Instrument;

/// Mode 1 of the observer constructor at 0x1548bb0. Both calls leave the
/// default sample limit of 1000 in place. The sink handles network scaling.
pub trait SchedulingObserver: Sized + Send + 'static {
    fn create(name: &str, threshold: f64, secondary: f64) -> Self;
    #[track_caller]
    fn record(&mut self, count: u64, seconds: f64);
}

pub struct Observers<O> {
    named: LazyLock<Mutex<FxHashMap<String, O>>>,
    all: LazyLock<Mutex<O>>,
}

impl<O: SchedulingObserver> Observers<O> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            named: LazyLock::new(|| Mutex::new(FxHashMap::default())),
            all: LazyLock::new(|| Mutex::new(O::create("tokio_spawn_forever_scheduled", 0.1, 3.0))),
        }
    }

    fn sample(&self, name: &str, interval: &Snapshot) {
        let seconds = interval.mean_seconds();
        if name.starts_with("tokio_scheduled_observer") {
            self.named
                .lock()
                .entry(name.to_owned())
                .or_insert_with(|| O::create(name, 0.1, 1.0))
                .record(interval.schedules, seconds);
        }
        self.all.lock().record(interval.schedules, seconds);
    }
}

impl<O: SchedulingObserver> Default for Observers<O> {
    fn default() -> Self {
        Self::new()
    }
}

// 0x5cfebc0. Poll totals saturate, individual counters wrap.
#[derive(Clone, Copy, Default)]
struct Snapshot {
    instrumented: u64,
    dropped: u64,
    first_polls: u64,
    idles: u64,
    schedules: u64,
    polls: u64,
    fast_polls: u64,
    slow_polls: u64,
    short_delays: u64,
    long_delays: u64,
    first_poll_time: Duration,
    idle_time: Duration,
    // Kept across the timer even though only the delay is reported.
    #[cfg_attr(not(test), allow(dead_code))]
    max_idle: Duration,
    scheduled_time: Duration,
    poll_time: Duration,
    fast_time: Duration,
    slow_time: Duration,
    short_delay_time: Duration,
    long_delay_time: Duration,
}

impl Snapshot {
    fn since(self, previous: Self, max_idle: Duration) -> Self {
        fn elapsed(now: Duration, old: Duration) -> Duration {
            Duration::from_nanos(now.as_nanos().wrapping_sub(old.as_nanos()) as u64)
        }
        Self {
            instrumented: self.instrumented.wrapping_sub(previous.instrumented),
            dropped: self.dropped.wrapping_sub(previous.dropped),
            first_polls: self.first_polls.wrapping_sub(previous.first_polls),
            idles: self.idles.wrapping_sub(previous.idles),
            schedules: self.schedules.wrapping_sub(previous.schedules),
            polls: self.polls.wrapping_sub(previous.polls),
            fast_polls: self.fast_polls.wrapping_sub(previous.fast_polls),
            slow_polls: self.slow_polls.wrapping_sub(previous.slow_polls),
            short_delays: self.short_delays.wrapping_sub(previous.short_delays),
            long_delays: self.long_delays.wrapping_sub(previous.long_delays),
            first_poll_time: elapsed(self.first_poll_time, previous.first_poll_time),
            idle_time: elapsed(self.idle_time, previous.idle_time),
            max_idle,
            scheduled_time: elapsed(self.scheduled_time, previous.scheduled_time),
            poll_time: elapsed(self.poll_time, previous.poll_time),
            fast_time: elapsed(self.fast_time, previous.fast_time),
            slow_time: elapsed(self.slow_time, previous.slow_time),
            short_delay_time: elapsed(self.short_delay_time, previous.short_delay_time),
            long_delay_time: elapsed(self.long_delay_time, previous.long_delay_time),
        }
    }

    fn mean_seconds(&self) -> f64 {
        // 0x15ed34d..0x15ed3b8 divides before conversion to binary64.
        let average = (self.scheduled_time.as_nanos() as u64)
            .checked_div(self.schedules)
            .unwrap_or(0);
        Duration::from_nanos(average).as_nanos() as f64 * 1e-9
    }
}

// The two duration thresholds follow the 18 shared counters. The sampler
// consumes only the schedule count and total delay from each snapshot.
#[repr(C)]
struct Metrics {
    instrumented: AtomicU64,
    first_polls: AtomicU64,
    idles: AtomicU64,
    schedules: AtomicU64,
    polls: [AtomicU64; 2],
    long_delays: AtomicU64,
    short_delays: AtomicU64,
    dropped: AtomicU64,
    first_poll_ns: AtomicU64,
    idle_ns: AtomicU64,
    interval_max_idle: AtomicU64,
    max_idle: AtomicU64,
    schedule_ns: AtomicU64,
    poll_ns: [AtomicU64; 2],
    delay_ns: [AtomicU64; 2],
    slow: Duration,
    long: Duration,
}

impl Metrics {
    #[inline]
    fn shared() -> Arc<Self> {
        Arc::new(Self::new())
    }
    fn new() -> Self {
        Self {
            instrumented: 0.into(),
            first_polls: 0.into(),
            idles: 0.into(),
            schedules: 0.into(),
            polls: Default::default(),
            long_delays: 0.into(),
            short_delays: 0.into(),
            dropped: 0.into(),
            first_poll_ns: 0.into(),
            idle_ns: 0.into(),
            interval_max_idle: 0.into(),
            max_idle: 0.into(),
            schedule_ns: 0.into(),
            poll_ns: Default::default(),
            delay_ns: Default::default(),
            slow: Duration::from_micros(50),
            long: Duration::from_micros(50),
        }
    }

    #[inline(never)]
    fn snapshot(&self) -> Snapshot {
        let polls = self.polls[0]
            .load(Relaxed)
            .saturating_add(self.polls[1].load(Relaxed));
        let poll_time = Duration::from_nanos(self.poll_ns[0].load(Relaxed))
            .saturating_add(Duration::from_nanos(self.poll_ns[1].load(Relaxed)));
        Snapshot {
            instrumented: self.instrumented.load(Relaxed),
            dropped: self.dropped.load(Relaxed),
            first_polls: self.first_polls.load(Relaxed),
            idles: self.idles.load(Relaxed),
            schedules: self.schedules.load(Relaxed),
            polls,
            fast_polls: self.polls[0].load(Relaxed),
            slow_polls: self.polls[1].load(Relaxed),
            short_delays: self.short_delays.load(Relaxed),
            long_delays: self.long_delays.load(Relaxed),
            first_poll_time: Duration::from_nanos(self.first_poll_ns.load(Relaxed)),
            idle_time: Duration::from_nanos(self.idle_ns.load(Relaxed)),
            max_idle: Duration::from_nanos(self.max_idle.load(Relaxed)),
            scheduled_time: Duration::from_nanos(self.schedule_ns.load(Relaxed)),
            poll_time,
            fast_time: Duration::from_nanos(self.poll_ns[0].load(Relaxed)),
            slow_time: Duration::from_nanos(self.poll_ns[1].load(Relaxed)),
            short_delay_time: Duration::from_nanos(self.delay_ns[0].load(Relaxed)),
            long_delay_time: Duration::from_nanos(self.delay_ns[1].load(Relaxed)),
        }
    }

    fn intervals(self: &Arc<Self>) -> impl Iterator<Item = Snapshot> + use<> {
        let metrics = Arc::clone(self);
        let mut previous = None;
        std::iter::from_fn(move || {
            let current = metrics.snapshot();
            let max_idle = Duration::from_nanos(metrics.interval_max_idle.swap(0, Relaxed));
            Some(match previous.replace(current) {
                None => current,
                Some(old) => current.since(old, max_idle),
            })
        })
    }

    fn scheduled(&self, start: Instant, last: u64, wake: u64, now: Instant) {
        if last < wake {
            self.idles.fetch_add(1, Relaxed);
            let idle = wake.saturating_sub(last);
            self.interval_max_idle.fetch_max(idle, Relaxed);
            self.max_idle.fetch_max(idle, Relaxed);
            self.idle_ns.fetch_add(idle, Relaxed);
        }
        if wake != 0 {
            self.schedules.fetch_add(1, Relaxed);
            let at = start.checked_add(Duration::from_nanos(wake)).unwrap_or(now);
            let delay = nanos(now.duration_since(at));
            let long = Duration::from_nanos(delay) >= self.long;
            let count = if long {
                &self.long_delays
            } else {
                &self.short_delays
            };
            count.fetch_add(1, Relaxed);
            self.delay_ns[usize::from(long)].fetch_add(delay, Relaxed);
            self.schedule_ns.fetch_add(delay, Relaxed);
        }
    }
}

fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().try_into().unwrap_or(u64::MAX)
}

struct WakeState {
    metrics: Arc<Metrics>,
    started: Instant,
    wake_ns: AtomicU64,
    parent: AtomicWaker,
}

impl ArcWake for WakeState {
    fn wake_by_ref(state: &Arc<Self>) {
        // Keep the first wake between polls, forwarding even duplicate wakes.
        if let Ok(elapsed) = u64::try_from(Instant::now().duration_since(state.started).as_nanos())
        {
            let _ = state.wake_ns.compare_exchange(0, elapsed, Relaxed, Relaxed);
        }
        state.parent.wake();
    }
}

struct Measured<T> {
    task: T,

    polled: bool,
    last: u64,
    state: Arc<WakeState>,
}

impl<T> Measured<T> {
    fn new(metrics: &Arc<Metrics>, task: T) -> Self {
        let metrics = Arc::clone(metrics);
        metrics.instrumented.fetch_add(1, Relaxed);
        let state = WakeState {
            metrics,
            started: Instant::now(),
            wake_ns: 0.into(),
            parent: AtomicWaker::new(),
        };
        Self {
            task,
            polled: false,
            last: 0,
            state: Arc::new(state),
        }
    }
}

impl<T> Drop for Measured<T> {
    fn drop(&mut self) {
        self.state.metrics.dropped.fetch_add(1, Relaxed);
    }
}

impl<T: Future + Unpin> Future for Measured<T> {
    type Output = T::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T::Output> {
        let parent = cx.waker();
        let this = self.get_mut();
        let now = Instant::now();
        let metrics = &*this.state.metrics;
        let started = this.state.started;
        if !this.polled {
            this.polled = true;
            metrics
                .first_poll_ns
                .fetch_add(nanos(now.duration_since(started)), Relaxed);
            metrics.first_polls.fetch_add(1, Relaxed);
        }
        let wake = this.state.wake_ns.swap(0, Relaxed);
        metrics.scheduled(started, this.last, wake, now);
        this.state.parent.register(parent);
        let waker = waker_ref(&this.state);
        let mut inner = Context::from_waker(&waker);
        let before = Instant::now();
        let result = Pin::new(&mut this.task).poll(&mut inner);
        let after = Instant::now();
        this.last = nanos(after.duration_since(started));
        let duration = after.duration_since(before);
        let index = usize::from(duration >= metrics.slow);
        metrics.polls[index].fetch_add(1, Relaxed);
        metrics.poll_ns[index].fetch_add(nanos(duration), Relaxed);
        result
    }
}

fn outer<T: Future<Output = ()> + Send + Unpin + 'static, O: SchedulingObserver>(
    name: &str,
    task: T,
    report: Reporter,
    observers: impl Fn() -> &'static Observers<O> + Copy + Send + 'static,
) {
    let name = name.to_owned();
    let _label = format!("tokio_spawn_forever_outer: {name}");
    drop(tokio::spawn(async move {
        let message = {
            let metrics = Metrics::shared();
            {
                let name = name.clone();
                let monitor = Arc::clone(&metrics);
                let _label = format!("Sampler: {name}");
                drop(tokio::spawn(async move {
                    for interval in monitor.intervals() {
                        observers().sample(&name, &interval);
                        wait(60.0, tokio::time::sleep).await;
                    }
                }));
            }
            let handle = tokio::spawn(Measured::new(&metrics, task));
            let result = handle.await;
            cached_arguments();
            let err = match result {
                Ok(()) => "tokio_spawn_forever ended in an Ok variant".to_owned(),
                Err(error) => format!("tokio_spawn_forever error {error}"),
            };
            err
        };
        report(message);
    }));
}

/// Worker handoff at 0x15d6730 for `scheduled::launch`. Each branch starts
/// a sampler, measures the worker and reports both join outcomes. Only the
/// inner worker carries the optional tracing span.
///
/// # Panics
/// Requires a Tokio runtime with timers. The supplied exit hook is called
/// after the termination report and the watcher's grace period.
pub fn handoff<O: SchedulingObserver>(
    name: &str,
    trace: bool,
    task: Task,
    observers: impl Fn() -> &'static Observers<O> + Copy + Send + 'static,
    warn: impl FnOnce(Arguments<'_>) + Send + 'static,
    exit: impl FnOnce(i32) + Send + 'static,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let report = make_reporter!(name, tx);
    if trace {
        let task = task.instrument(
            tracing::info_span!(target: "base::lu", "tokio_spawn_forever", discriminant = name),
        );
        outer(name, task, report, observers);
    } else {
        outer(name, task, report, observers);
    }
    crasher(
        "tokio_spawn_forever",
        name,
        rx,
        warn,
        tokio::time::sleep,
        exit,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Wake, Waker};

    #[derive(Debug)]
    struct Sink {
        name: String,
        secondary: f64,
        records: Vec<(u64, f64)>,
    }

    impl SchedulingObserver for Sink {
        fn create(name: &str, threshold: f64, secondary: f64) -> Self {
            assert_eq!(threshold, 0.1);
            Self {
                name: name.to_owned(),
                secondary,
                records: Vec::new(),
            }
        }

        fn record(&mut self, count: u64, seconds: f64) {
            self.records.push((count, seconds));
        }
    }

    #[test]
    fn prefix_selects_full_name_and_zero_still_records() {
        let observers = Observers::<Sink>::new();
        let mut interval = Snapshot {
            scheduled_time: Duration::from_nanos(11),
            ..Snapshot::default()
        };
        for name in [
            "",
            "tokio_scheduled_observe",
            "tokio_scheduled_observeR",
            "_tokio_scheduled_observer",
        ] {
            observers.sample(name, &interval);
        }
        assert!(LazyLock::get(&observers.named).is_none());
        let prefix = "tokio_scheduled_observer";
        observers.sample(prefix, &interval);
        interval.schedules = 3;
        observers.sample(prefix, &interval);
        observers.sample("tokio_scheduled_observerβ", &interval);
        let map = observers.named.lock();
        assert_eq!(map.len(), 2);
        assert_eq!(map[prefix].secondary, 1.0);
        assert_eq!(map[prefix].records, [(0, 0.0), (3, 3.0 * 1e-9)]);
        assert_eq!(map["tokio_scheduled_observerβ"].records, [(3, 3.0 * 1e-9)]);
        drop(map);
        let all = observers.all.lock();
        assert_eq!(all.name, "tokio_spawn_forever_scheduled");
        assert_eq!(all.secondary, 3.0);
        assert_eq!(&all.records[..5], &[(0, 0.0); 5]);
        assert_eq!(&all.records[5..], &[(3, 3.0 * 1e-9); 2]);
    }

    #[test]
    fn interval_deltas_wrap_and_totals_saturate() {
        let metrics = Arc::new(Metrics::new());
        metrics.polls[0].store(u64::MAX, Relaxed);
        metrics.polls[1].store(7, Relaxed);
        metrics.schedule_ns.store(u64::MAX, Relaxed);
        metrics.schedules.store(u64::MAX - 1, Relaxed);
        let mut intervals = metrics.intervals();
        let first = intervals.next().unwrap();
        assert_eq!(first.polls, u64::MAX);
        assert_eq!(first.schedules, u64::MAX - 1);
        metrics.schedules.fetch_add(3, Relaxed);
        metrics.schedule_ns.fetch_add(10, Relaxed);
        let next = intervals.next().unwrap();
        assert_eq!(
            (next.schedules, next.scheduled_time),
            (3, Duration::from_nanos(10))
        );
        assert_eq!(next.mean_seconds(), 3.0 * 1e-9);
        assert_eq!(intervals.next().unwrap().schedules, 0);
        assert_eq!(nanos(Duration::MAX), u64::MAX);
    }

    #[test]
    fn wake_inside_poll_has_delay_without_idle() {
        let metrics = Arc::new(Metrics::new());
        let mut intervals = metrics.intervals();
        let start = Instant::now();
        let add = |ns| start + Duration::from_nanos(ns);
        metrics.scheduled(start, 1, 0, add(42));
        metrics.scheduled(start, 10, 11, add(50_010));
        metrics.scheduled(start, 20, 20, add(50_020));
        metrics.scheduled(start, 40, 30, add(20));
        let first = intervals.next().unwrap();
        assert_eq!(
            (
                first.idles,
                first.schedules,
                first.long_delays,
                first.short_delays
            ),
            (1, 3, 1, 2)
        );
        assert_eq!(first.scheduled_time, Duration::from_nanos(99_999));
        assert_eq!(first.max_idle, Duration::from_nanos(1));
        assert_eq!(intervals.next().unwrap().max_idle, Duration::ZERO);
        assert_eq!(metrics.snapshot().max_idle, Duration::from_nanos(1));
    }

    struct Count(AtomicU64);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    #[test]
    fn first_wake_wins_until_next_poll_and_drop_counts_once() {
        let metrics = Arc::new(Metrics::new());
        let mut measured = Measured::new(&metrics, std::future::pending::<()>());
        let count = Arc::new(Count(0.into()));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut measured).poll(&mut cx).is_pending());
        measured.state.wake_ns.store(1, Relaxed);
        WakeState::wake_by_ref(&measured.state);
        WakeState::wake(Arc::clone(&measured.state));
        assert_eq!(count.0.load(Relaxed), 1);
        assert_eq!(measured.state.wake_ns.load(Relaxed), 1);
        assert!(Pin::new(&mut measured).poll(&mut cx).is_pending());
        assert_eq!(measured.state.wake_ns.load(Relaxed), 0);
        drop(measured);
        let snapshot = metrics.snapshot();
        assert_eq!(
            (
                snapshot.instrumented,
                snapshot.dropped,
                snapshot.first_polls,
                snapshot.schedules,
                snapshot.polls
            ),
            (1, 1, 1, 1, 2)
        );
    }

    #[test]
    fn both_launch_paths_report_join_outcome_and_start_sampling() {
        static OBSERVERS: Observers<Sink> = Observers::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            for trace in [false, true] {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let name = format!("tokio_scheduled_observer_{trace}");
                handoff(
                    &name,
                    trace,
                    Box::pin(async move {
                        tokio::task::yield_now().await;
                        if trace {
                            panic!("test worker stopped")
                        }
                    }),
                    || &OBSERVERS,
                    move |msg| tx.send(msg.to_string()).unwrap(),
                    |_| panic!("unexpected exit"),
                );
                let warning = tokio::time::timeout(Duration::from_secs(5), rx)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(warning.contains(&format!(
                    "crashing process because tokio_spawn_forever ended, name={name} err="
                )));
                if trace {
                    assert!(warning.contains("tokio_spawn_forever error task "));
                    assert!(warning.contains("test worker stopped"));
                } else {
                    assert!(warning.contains("tokio_spawn_forever ended in an Ok variant"));
                }
                assert_eq!(OBSERVERS.named.lock()[&name].records.len(), 1);
            }
        });
    }
}
