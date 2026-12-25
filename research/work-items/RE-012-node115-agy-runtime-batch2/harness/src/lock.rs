//! Profiled reader-writer lock read measurement matching Node #115 `net_utils/src/rw_lock.rs`.
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    pub(crate) samples: Mutex<sampler::Samples>,
    pub(crate) writer: sampler::Stamp,
    pub(crate) origin: Instant,
}

#[repr(C)]
pub struct Lock<S> {
    pub(crate) prefix: [u64; 5],
    pub(crate) tracking: Option<Tracking>,
    pub(crate) middle: [u64; 89],
    pub(crate) sample_writes: bool,
    pub(crate) rest: [u64; 84],
    pub(crate) sample: bool,
    pub(crate) inner: RwLock<S>,
    pub(crate) enabled: bool,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

#[inline(always)]
fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    }
}

#[inline(always)]
fn measure<S, R>(l: &Lock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (R, f64, f64) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (r, wait, held)
}

#[inline(always)]
fn report_slow(seconds: f64) {
    if seconds > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
}

impl<S> Lock<S> {
    pub fn new(value: S) -> Self {
        Self {
            prefix: [0; 5],
            tracking: None,
            middle: [0; 89],
            sample_writes: false,
            rest: [0; 84],
            sample: false,
            inner: RwLock::new(value),
            enabled: false,
        }
    }

    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    #[inline(always)]
    pub fn timed<T>(&self, allow: bool, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let ((value, blocked), wait, held) = self.finish_sample(
            allow,
            measure(self, |guard| {
                let Some(t) = tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            }),
        );
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        report_slow(wait + held);
        value
    }

    #[inline(always)]
    pub fn compute_read<T>(&self, read: impl FnOnce(&S) -> T, site: Site) -> T {
        self.timed(self.enabled, &site, read)
    }
}

pub type Id = (u64, bool);
