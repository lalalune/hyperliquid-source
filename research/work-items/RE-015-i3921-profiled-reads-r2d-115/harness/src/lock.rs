//! Read path of the profiled reader-writer lock. Opaque spans have no inferred contents.
use crate::model::{Chain, Destination, Schedule};
use parking_lot::{RwLock, RwLockReadGuard};
use sampler::Address;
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

/// Acquires, reads and releases between three clock reads.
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

type Tracked<T> = (T, Option<f64>);

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<R>(&self, allow: bool, timed: R) -> R {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    /// Measurement and report in one helper, a candidate for inlining.
    #[inline]
    fn timed<'g, T>(&'g self, tracking: &Option<Tracking>, read: impl FnOnce(RwLockReadGuard<'g, S>) -> Tracked<T>, site: &Site) -> T {
        let allow = self.enabled;
        let Timed { wait, held, value: (value, blocked) } = self.finish_sample(allow, measure(|| self.inner.read(), read));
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

    /// The compared function is the closure given to `scope`. The call site is declared before the closure's slot.
    #[inline(always)]
    pub fn read<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            self.timed(
                &self.tracking,
                move |guard: RwLockReadGuard<'_, S>| {
                    let Some(t) = &self.tracking else { return (read(&guard), None) };
                    let enter = nanos(t);
                    let value = read(&guard);
                    (value, overlap(t, enter))
                },
                {
                    place = *site;
                    &place
                },
            )
        })
    }

    /// Measurement alone.
    #[inline]
    fn acquire<'g, T>(&'g self, read: impl FnOnce(RwLockReadGuard<'g, S>) -> T, _site: &Site) -> Timed<T> {
        let allow = self.enabled;
        self.finish_sample(allow, measure(|| self.inner.read(), read))
    }

    /// Report alone.
    #[inline]
    fn report<T>(&self, timed: Timed<Tracked<T>>, site: &Site) -> T {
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

    /// The same read with measurement and report as two helpers.
    #[inline(always)]
    pub fn read_in_parts<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let timed = self.acquire(
                move |guard: RwLockReadGuard<'_, S>| {
                    let Some(t) = &self.tracking else { return (read(&guard), None) };
                    let enter = nanos(t);
                    let value = read(&guard);
                    (value, overlap(t, enter))
                },
                {
                    place = *site;
                    &place
                },
            );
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

/// 0x120-byte reply with four plain vectors.
#[repr(C)]
pub struct Fees {
    pub lead: Option<u64>,
    pub head: [u64; 6],
    pub first: Vec<[u64; 4]>,
    pub schedule: Schedule,
    pub tail: [u64; 16],
}

// The two readers below are placeholders. They are instantiated in this module, the one of the compared closures, so that
// the compiler sees that their pointer arguments are only read.
#[inline(never)]
pub fn fees(user: &Address, chain: &Chain) -> Fees {
    black_box((chain as *const Chain as usize, *user));
    assert!(black_box(true));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn write(destination: Destination, chain: &Chain, name: &str, flag: bool) {
    let owned = Box::new(destination);
    black_box((owned, chain as *const Chain as usize, name, flag));
    assert!(black_box(true));
}
