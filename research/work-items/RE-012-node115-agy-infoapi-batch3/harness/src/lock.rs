//! Read path of the profiled reader-writer lock for node #115 info-api Batch 3.
use parking_lot::{RwLock, RwLockReadGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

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

const _: () = {
    use {crate::model::State, std::mem::offset_of};
    assert!(offset_of!(Lock<State>, tracking) == 0x28 && offset_of!(Tracking, writer) == 0xf0);
    assert!(offset_of!(Tracking, origin) == 0xf8 && offset_of!(Lock<State>, sample) == 0x6a0);
    assert!(offset_of!(Lock<State>, inner) == 0x6a8 && offset_of!(Lock<State>, enabled) == 0xb20);
};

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
pub(crate) fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

#[repr(C)]
struct TimedRwh<R> {
    value: R,
    wait: f64,
    held: f64,
}

#[inline(always)]
fn measure<G, R>(acquire: impl FnOnce() -> G, work: impl FnOnce(G) -> R) -> Timed<R> {
    let start = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let value = work(guard);
    let held = elapsed(acquired, Instant::now());
    Timed { wait, held, value }
}

#[inline(always)]
fn measure_rwh<G, R>(acquire: impl FnOnce() -> G, work: impl FnOnce(G) -> R) -> TimedRwh<R> {
    let start = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let value = work(guard);
    let held = elapsed(acquired, Instant::now());
    TimedRwh { value, wait, held }
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// 10_FIRST variant: place = *site precedes the timed helper (inlined always).
    #[inline(always)]
    pub fn compute_read_10<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let tracked = move |guard: RwLockReadGuard<'_, S>| {
                let Some(t) = &self.tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            };
            place = *site;
            self.timed_10(&self.tracking, tracked, &place)
        })
    }

    #[inline(always)]
    fn timed_10<'g, T>(
        &'g self,
        tracking: &Option<Tracking>,
        read: impl FnOnce(RwLockReadGuard<'g, S>) -> (T, Option<f64>),
        site: &Site,
    ) -> T {
        let allow = self.enabled;
        let Timed { wait, held, value: (value, blocked) } =
            self.finish_sample(allow, measure(|| self.inner.read(), read));
        if let Some(t) = tracking && let Some(o) = blocked {
            sampler::record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&crate::model::REPORT);
        }
        value
    }

    /// 00_FIRST + value-before-times variant for 8-byte-aligned owned replies (0x2a47db0).
    #[inline(always)]
    pub fn compute_read_rwh<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            self.timed_rwh(&self.tracking, move |guard: RwLockReadGuard<'_, S>| {
                let Some(t) = &self.tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            }, {
                place = *site;
                &place
            })
        })
    }

    #[inline]
    fn timed_rwh<'g, T>(
        &'g self,
        tracking: &Option<Tracking>,
        read: impl FnOnce(RwLockReadGuard<'g, S>) -> (T, Option<f64>),
        site: &Site,
    ) -> T {
        let allow = self.enabled;
        let TimedRwh { value: (value, blocked), wait, held } =
            self.finish_sample(allow, measure_rwh(|| self.inner.read(), read));
        if let Some(t) = tracking && let Some(o) = blocked {
            sampler::record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&crate::model::REPORT);
        }
        value
    }
}

pub type Id = (u64, bool);

#[inline(never)]
pub fn scope<R>(id: &Id, run: impl FnOnce() -> R) -> R {
    if !id.1 {
        return run();
    }
    let held = black_box(id.0);
    let r = run();
    black_box(held);
    r
}

#[inline(never)]
pub fn hold<T>(value: T) {
    drop(black_box(value));
}
