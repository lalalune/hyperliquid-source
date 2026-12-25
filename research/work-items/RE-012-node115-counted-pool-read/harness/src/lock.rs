//! Read path of the profiled reader-writer lock that reports to a call counter. Opaque spans have no inferred contents.
use parking_lot::{RwLock, RwLockReadGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, time::Instant};

#[repr(C)]
pub struct Tracking {
    pub(crate) samples: [u64; 30],
    pub(crate) writer: sampler::Stamp,
    pub(crate) origin: Instant,
}
#[repr(C)]
pub struct Lock<S> {
    pub(crate) head: [u64; 3],
    pub(crate) pair: (u64, u64),
    pub(crate) tracking: Option<Tracking>,
    pub(crate) rest: [u64; 174],
    pub(crate) sample: bool,
    pub(crate) inner: RwLock<S>,
    pub(crate) profile: sampler::Profile,
    pub(crate) enabled: bool,
}

/// Offsets read from the node, for the 0x470-byte state.
const _: () = {
    use {crate::model::Engine, std::mem::offset_of};
    assert!(offset_of!(Lock<Engine>, pair) == 0x18 && offset_of!(Lock<Engine>, tracking) == 0x28);
    assert!(offset_of!(Tracking, writer) == 0xf0 && offset_of!(Tracking, origin) == 0xf8);
    assert!(offset_of!(Lock<Engine>, sample) == 0x6a0 && offset_of!(Lock<Engine>, inner) == 0x6a8);
    assert!(offset_of!(Lock<Engine>, profile) == 0xb20 && offset_of!(Lock<Engine>, enabled) == 0xb40);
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
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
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
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    /// Reads under the lock, inside the outer lock scope. The record of the overlap and the call counter belong to the
    /// scope closure itself: in a helper their common successor would become the last block.
    #[inline(always)]
    pub fn compute_read<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let lock = self;
            let read = read;
            let site = *site;
            let allow = lock.enabled;
            let tracking = &lock.tracking;
            let timed = measure(|| lock.inner.read(), |guard: RwLockReadGuard<'_, S>| {
                let Some(t) = tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            });
            let Timed { wait, held, value: (value, blocked) } = lock.finish_sample(allow, timed);
            if let Some(t) = tracking
                && let Some(o) = blocked
            {
                sampler::record(&t.samples, site, o);
            }
            sampler::finish(&lock.profile, &site, lock.pair, wait, held);
            value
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
