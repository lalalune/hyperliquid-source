#![forbid(unsafe_code)]
use futures_util::task::{ArcWake, AtomicWaker, WakerRef, waker_ref};
use pin_project_lite::pin_project;
use std::future::Future;
use std::hint::black_box;
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

#[repr(C)]
struct Metrics {
    instrumented: AtomicU64,
    first_polls: AtomicU64,
    idles: AtomicU64,
    schedules: AtomicU64,
    fast_polls: AtomicU64,
    slow_polls: AtomicU64,
    long_delays: AtomicU64,
    short_delays: AtomicU64,
    dropped: AtomicU64,
    first_poll_ns: AtomicU64,
    idle_ns: AtomicU64,
    interval_max_idle: AtomicU64,
    max_idle: AtomicU64,
    schedule_ns: AtomicU64,
    fast_poll_ns: AtomicU64,
    slow_poll_ns: AtomicU64,
    short_delay_ns: AtomicU64,
    long_delay_ns: AtomicU64,
    slow: Duration,
    long: Duration,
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

impl WakeState {
    #[inline]
    fn register_and_waker<'a>(self: &'a Arc<Self>, parent: &Waker) -> WakerRef<'a> {
        self.parent.register(parent);
        waker_ref(self)
    }
}

impl ArcWake for WakeState {
    fn wake_by_ref(state: &Arc<Self>) {
        if let Ok(elapsed) = u64::try_from(Instant::now().duration_since(state.started).as_nanos()) {
            let _ = state.wake_ns.compare_exchange(0, elapsed, Relaxed, Relaxed);
        }
        state.parent.wake();
    }
}

pin_project! {
    struct Measured<T> {
        #[pin]
        task: T,
        polled: bool,
        last: u64,
        state: Arc<WakeState>,
        #[pin]
        _pin: PhantomPinned,
    }
}

impl<T: Future> Future for Measured<T> {
    type Output = T::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T::Output> {
        let parent = cx.waker();
        let this = self.project();
        let now = Instant::now();
        let metrics = &*this.state.metrics;
        let started = this.state.started;
        if !*this.polled {
            *this.polled = true;
            metrics.first_poll_ns.fetch_add(nanos(now.duration_since(started)), Relaxed);
            metrics.first_polls.fetch_add(1, Relaxed);
        }
        let wake = this.state.wake_ns.swap(0, Relaxed);
        if *this.last < wake {
            metrics.idles.fetch_add(1, Relaxed);
            let idle = wake.saturating_sub(*this.last);
            metrics.interval_max_idle.fetch_max(idle, Relaxed);
            metrics.max_idle.fetch_max(idle, Relaxed);
            metrics.idle_ns.fetch_add(idle, Relaxed);
        }
        if wake != 0 {
            metrics.schedules.fetch_add(1, Relaxed);
            let at = started.checked_add(Duration::from_nanos(wake)).unwrap_or(now);
            let delay = nanos(now.duration_since(at));
            let (count, total) = if Duration::from_nanos(delay) >= metrics.long {
                (&metrics.long_delays, &metrics.long_delay_ns)
            } else {
                (&metrics.short_delays, &metrics.short_delay_ns)
            };
            count.fetch_add(1, Relaxed);
            total.fetch_add(delay, Relaxed);
            metrics.schedule_ns.fetch_add(delay, Relaxed);
        }
        let waker = this.state.register_and_waker(parent);
        let mut inner = Context::from_waker(&waker);
        let before = Instant::now();
        let result = this.task.poll(&mut inner);
        let after = Instant::now();
        *this.last = nanos(after.duration_since(started));
        let duration = after.duration_since(before);
        let slow = duration >= metrics.slow;
        let poll_ns = nanos(duration);
        let (count, total) = if slow {
            (&metrics.slow_polls, &metrics.slow_poll_ns)
        } else {
            (&metrics.fast_polls, &metrics.fast_poll_ns)
        };
        count.fetch_add(1, Relaxed);
        total.fetch_add(poll_ns, Relaxed);
        result
    }
}

fn main() {
    type Plain = Pin<Box<dyn Future<Output = ()> + Send>>;
    type Traced = tracing::instrument::Instrumented<Plain>;
    let f1: fn(Pin<&mut Measured<Plain>>, &mut Context<'_>) -> Poll<()> = <Measured<Plain> as Future>::poll;
    let f2: fn(Pin<&mut Measured<Traced>>, &mut Context<'_>) -> Poll<()> = <Measured<Traced> as Future>::poll;
    black_box((f1 as usize, f2 as usize));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;
    use std::pin::pin;

    struct NoopWake;
    impl ArcWake for NoopWake {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    #[test]
    fn measured_poll_records_first_poll_and_completion() {
        let metrics = Arc::new(Metrics {
            instrumented: AtomicU64::new(1),
            first_polls: AtomicU64::new(0),
            idles: AtomicU64::new(0),
            schedules: AtomicU64::new(0),
            fast_polls: AtomicU64::new(0),
            slow_polls: AtomicU64::new(0),
            long_delays: AtomicU64::new(0),
            short_delays: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            first_poll_ns: AtomicU64::new(0),
            idle_ns: AtomicU64::new(0),
            interval_max_idle: AtomicU64::new(0),
            max_idle: AtomicU64::new(0),
            schedule_ns: AtomicU64::new(0),
            fast_poll_ns: AtomicU64::new(0),
            slow_poll_ns: AtomicU64::new(0),
            short_delay_ns: AtomicU64::new(0),
            long_delay_ns: AtomicU64::new(0),
            slow: Duration::from_secs(10),
            long: Duration::from_secs(10),
        });
        let state = Arc::new(WakeState {
            metrics: Arc::clone(&metrics),
            started: Instant::now(),
            wake_ns: AtomicU64::new(0),
            parent: AtomicWaker::new(),
        });
        let fut = pin!(Measured {
            task: ready(42u32),
            polled: false,
            last: 0,
            state,
            _pin: PhantomPinned,
        });
        let noop = Arc::new(NoopWake);
        let waker = waker_ref(&noop);
        let mut cx = Context::from_waker(&waker);
        assert_eq!(fut.poll(&mut cx), Poll::Ready(42));
        assert_eq!(metrics.first_polls.load(Relaxed), 1);
        assert_eq!(metrics.fast_polls.load(Relaxed), 1);
    }
}
