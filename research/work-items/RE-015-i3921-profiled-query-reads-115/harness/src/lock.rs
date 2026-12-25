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

/// Offsets read from the node, for the 0x470-byte state.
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
pub(crate) fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

/// One timed read. As a struct its layout follows alignment, so a 16-byte aligned value precedes both times.
struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

impl<S> Lock<S> {
    /// The rest of a read under a held guard. Only a candidate for inlining, so it is simplified on its own first.
    #[inline]
    fn under<T>(&self, guard: RwLockReadGuard<'_, S>, read: impl FnOnce(&S) -> T) -> (T, Option<f64>) {
        let Some(t) = &self.tracking else { return (read(&guard), None) };
        let enter = nanos(t);
        let value = read(&guard);
        (value, overlap(t, enter))
    }

    #[inline(always)]
    fn finish_sample<R>(&self, allow: bool, timed: R) -> R {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// Acquires, reads and releases. The call site is an argument, declared by the caller before the closure's slot.
    #[inline(always)]
    fn timed<T>(&self, read: impl FnOnce(&S) -> T, _site: &Site) -> Timed<(T, Option<f64>)> {
        let allow = self.enabled;
        let start = Instant::now();
        let guard = self.inner.read();
        let acquired = Instant::now();
        let wait = elapsed(start, acquired);
        let value = self.under(guard, read);
        let held = elapsed(acquired, Instant::now());
        self.finish_sample(allow, Timed { wait, held, value })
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
    pub fn read<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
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
