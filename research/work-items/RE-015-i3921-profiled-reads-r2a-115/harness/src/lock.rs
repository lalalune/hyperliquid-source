//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
use parking_lot::{RwLock, RwLockReadGuard};
pub use sampler::{CodeLocation as Site, Tracking};
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, time::Instant};

#[repr(C)]
pub struct Lock<S> {
    prefix: [u64; 5],
    tracking: Option<Tracking>,
    rest: [u64; 174],
    sample: bool,
    inner: RwLock<S>,
    enabled: bool,
}

/// Offsets read from the node, for the 0x470-byte state.
const _: () = {
    use {crate::model::State, std::mem::offset_of};
    assert!(offset_of!(Lock<State>, tracking) == 0x28 && offset_of!(Tracking, writer) == 0xf0);
    assert!(offset_of!(Tracking, origin) == 0xf8 && offset_of!(Lock<State>, sample) == 0x6a0);
    assert!(offset_of!(Lock<State>, inner) == 0x6a8 && offset_of!(Lock<State>, enabled) == 0xb20);
};

pub type Guard<'a, S> = RwLockReadGuard<'a, S>;

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

/// One timed read.
struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

/// Times an acquisition and the work under it.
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

impl<S> Lock<S> {
    /// The reader gets the guard. Entry time and overlap are plain functions of another crate, so the reading crate is
    /// simplified with calls in their place.
    #[inline(always)]
    fn under<T>(&self, guard: Guard<'_, S>, read: impl FnOnce(&Guard<'_, S>) -> T) -> (T, Option<f64>) {
        let Some(t) = &self.tracking else { return (read(&guard), None) };
        let enter = sampler::nanos(t);
        let value = read(&guard);
        (value, sampler::overlap(t, enter))
    }

    #[inline(always)]
    fn finish_sample<R>(&self, allow: bool, timed: R) -> R {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// The call site is an argument, declared by the caller before the reader's slot.
    #[inline(always)]
    fn timed<T>(&self, read: impl FnOnce(&Guard<'_, S>) -> T, _site: &Site) -> Timed<(T, Option<f64>)> {
        let allow = self.enabled;
        self.finish_sample(allow, measure(|| self.inner.read(), |guard| self.under(guard, read)))
    }

    #[inline(always)]
    fn report<T>(&self, timed: Timed<(T, Option<f64>)>, site: &Site) -> T {
        let Timed { wait, held, value: (value, blocked) } = timed;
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

    /// The compared function is the closure given to `scope`.
    #[inline(always)]
    pub fn read<T>(&self, id: &Id, read: impl FnOnce(&Guard<'_, S>) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let timed = self.timed(read, {
                place = *site;
                &place
            });
            self.report(timed, &place)
        })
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
