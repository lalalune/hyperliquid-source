//! RE-002 #11389 (project-authored, MIT): layout stand-ins for the metrics-instrumented task wrapper that node #115
//! spawns at 0x15c8d30 and 0x15c9d40 (field offsets from the #115 drop glue 0x15bd620 and 0x15be640:
//! wrapper state Arc at the end of the wrapper, Metrics Arc at state data +0x20, dropped counter at metrics data +0x40).
//! This is not the upstream crate's source; it reproduces the layout and the Drop work only.
use core::cell::UnsafeCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[repr(C)]
pub struct Metrics {
    pub counts: [AtomicU64; 8],
    pub dropped: AtomicU64,
    pub rest: [AtomicU64; 9],
    pub slow: Duration,
    pub long: Duration,
}

pub struct AtomicWaker {
    pub state: AtomicUsize,
    pub waker: UnsafeCell<Option<Waker>>,
}
unsafe impl Send for AtomicWaker {}
unsafe impl Sync for AtomicWaker {}

pub struct WakeState {
    pub metrics: Arc<Metrics>,
    pub started: Instant,
    pub wake_ns: AtomicU64,
    pub parent: AtomicWaker,
}

pub struct Measured<T> {
    pub task: T,
    pub polled: bool,
    pub last: u64,
    pub state: Arc<WakeState>,
    pub pin: core::marker::PhantomPinned,
}

impl<T> Drop for Measured<T> {
    fn drop(&mut self) {
        self.state.metrics.dropped.fetch_add(1, Relaxed);
    }
}

impl<T: Future + Unpin> Future for Measured<T> {
    type Output = T::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T::Output> {
        let this = unsafe { self.get_unchecked_mut() };
        this.polled = true;
        this.last = this.state.wake_ns.load(Relaxed);
        Pin::new(&mut this.task).poll(cx)
    }
}

#[inline(never)]
pub fn new_state() -> Arc<WakeState> {
    let metrics = Arc::new(Metrics {
        counts: Default::default(),
        dropped: AtomicU64::new(0),
        rest: Default::default(),
        slow: Duration::from_micros(50),
        long: Duration::from_micros(50),
    });
    Arc::new(WakeState {
        metrics,
        started: Instant::now(),
        wake_ns: AtomicU64::new(0),
        parent: AtomicWaker { state: AtomicUsize::new(0), waker: UnsafeCell::new(None) },
    })
}

/// Drops a state reference here, so Arc<WakeState>::drop_slow is instantiated in this crate.
#[inline(never)]
pub fn release(state: Arc<WakeState>) {
    drop(state);
}

pub fn offsets() -> [usize; 6] {
    [
        core::mem::offset_of!(WakeState, metrics),
        core::mem::offset_of!(Metrics, dropped),
        core::mem::offset_of!(Measured<Pin<Box<dyn Future<Output = ()> + Send>>>, task),
        core::mem::offset_of!(Measured<Pin<Box<dyn Future<Output = ()> + Send>>>, state),
        core::mem::offset_of!(Measured<Pin<Box<dyn Future<Output = ()> + Send>>>, last),
        core::mem::size_of::<Measured<Pin<Box<dyn Future<Output = ()> + Send>>>>(),
    ]
}
