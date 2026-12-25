//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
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

/// Offsets read from the node.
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

/// Part of a tracked read that overlapped a waiting writer.
#[inline(always)]
fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    }
}

/// One timed read. As a struct its layout follows alignment, so a 16-byte aligned value precedes both times.
struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

/// Times an acquisition and the work under it. The acquisition is an argument of its own, declared before the work.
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

/// The reader runs with the guard; with tracking its overlap with a waiting writer is taken before the release.
macro_rules! tracked {
    ($lock:ident, $read:ident) => {
        move |guard: RwLockReadGuard<'_, S>| {
            let Some(t) = &$lock.tracking else {
                return ($read(&guard), None);
            };
            let enter = nanos(t);
            let value = $read(&guard);
            (value, overlap(t, enter))
        }
    };
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// One helper measures, records and reports.
    #[inline(always)]
    pub fn read_whole<T>(&self, id: &Id, read: impl FnOnce(&RwLockReadGuard<'_, S>) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            self.whole(&self.tracking, tracked!(self, read), {
                place = *site;
                &place
            })
        })
    }
    #[inline]
    fn whole<'g, T>(
        &'g self,
        tracking: &Option<Tracking>,
        read: impl FnOnce(RwLockReadGuard<'g, S>) -> (T, Option<f64>),
        site: &Site,
    ) -> T {
        let allow = self.enabled;
        let Timed {
            wait,
            held,
            value: (value, blocked),
        } = self.finish_sample(allow, measure(|| self.inner.read(), read));
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&crate::model::REPORT);
        }
        value
    }

    #[inline(always)]
    fn last<T>(&self, timed: Timed<(T, Option<f64>)>, site: &Site) -> T {
        let Timed {
            wait,
            held,
            value: (value, blocked),
        } = timed;
        if let Some(t) = &self.tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        if wait + held > 3.0 && sampler::enabled() {
            LazyLock::force(&crate::model::REPORT);
        }
        value
    }

    /// The part under the guard is a plain helper; everything around it is inlined always.
    #[inline(always)]
    pub fn read_under<T>(&self, id: &Id, read: impl FnOnce(&RwLockReadGuard<'_, S>) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let timed = self.around(read, {
                place = *site;
                &place
            });
            self.last(timed, &place)
        })
    }
    #[inline(always)]
    fn around<T>(&self, read: impl FnOnce(&RwLockReadGuard<'_, S>) -> T, _site: &Site) -> Timed<(T, Option<f64>)> {
        let allow = self.enabled;
        self.finish_sample(allow, measure(|| self.inner.read(), |guard| self.under(guard, read)))
    }
    #[inline]
    fn under<T>(&self, guard: RwLockReadGuard<'_, S>, read: impl FnOnce(&RwLockReadGuard<'_, S>) -> T) -> (T, Option<f64>) {
        let Some(t) = &self.tracking else { return (read(&guard), None) };
        let enter = nanos(t);
        let value = read(&guard);
        (value, overlap(t, enter))
    }
}

pub type Id = (u64, bool);

/// Outer lock scope. Its two call sites keep the closure body out of line.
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

/// Another owner of a reply, so that its release stays a function of its own, as in the node.
#[inline(never)]
pub fn hold<T>(value: T) {
    drop(black_box(value));
}
