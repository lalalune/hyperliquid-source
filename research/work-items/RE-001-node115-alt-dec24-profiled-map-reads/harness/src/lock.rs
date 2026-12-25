//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
use parking_lot::{RwLock, RwLockReadGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    pub(crate) samples: [u64; 30],
    pub(crate) writer: sampler::Stamp,
    pub(crate) origin: Instant,
}

#[repr(C)]
pub struct Lock<S> {
    pub(crate) prefix: [u64; 5],
    pub(crate) tracking: Option<Tracking>,
    pub(crate) rest: [u64; 174],
    pub(crate) sample: bool,
    pub(crate) inner: RwLock<S>,
    pub(crate) enabled: bool,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

/// Part of a tracked read that overlapped a waiting writer.
pub(crate) fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

/// A struct, not a tuple: 0x4fbcb40 stores the value before the durations and 0x4fbe360 after them,
/// which rustc only does when no field is pinned to the end.
struct Measured<R> {
    value: R,
    wait: f64,
    held: f64,
}

#[inline(always)]
fn measure<S, R>(l: &Lock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> Measured<R> {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    Measured { value: r, wait, held }
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    #[inline(always)]
    pub fn compute_read<T>(&self, read: impl FnOnce(&S) -> T, site: Site) -> T {
        self.timed(&site, read)
    }
    /// Entry of the outer scopes: the borrowed site is copied for the measurement.
    #[inline(always)]
    pub fn compute_read_at<T>(&self, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        let site = *site;
        self.timed(&site, read)
    }
    #[inline(always)]
    fn timed<T>(&self, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let allow = self.enabled;
        let Measured { value: (value, blocked), wait, held } = self.finish_sample(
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
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&REPORT);
        }
        value
    }
}

pub type Id = (u64, bool);
