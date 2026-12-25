//! Read and write paths of the profiled reader-writer lock. Opaque spans have no inferred contents.
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
pub use sampler::CodeLocation as Site;
use std::{hint::black_box, num::NonZeroUsize, sync::LazyLock, sync::atomic::Ordering, time::Instant};

pub(crate) static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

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

/// Part of a tracked read that overlapped a waiting writer.
#[inline(always)]
pub(crate) fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

#[inline(always)]
fn measure<S, R>(l: &Lock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (f64, f64, R) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (wait, held, r)
}

#[inline]
fn with_guard<S, R>(mut guard: RwLockWriteGuard<'_, S>, f: impl FnOnce(&mut S) -> R) -> R {
    let r = f(&mut guard);
    drop(guard);
    r
}

#[inline]
fn flush(tracking: &Option<Tracking>) {
    if let Some(t) = tracking {
        let mut samples = t.samples.lock();
        sampler::drain(&mut samples);
    }
}

#[inline(always)]
fn report_slow(seconds: f64) {
    if seconds > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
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
        self.timed(self.enabled, &site, read)
    }
    /// Entry of the outer scopes: the borrowed site is copied for the measurement.
    #[inline(always)]
    pub fn compute_read_at<T>(&self, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        let site = *site;
        self.timed(self.enabled, &site, read)
    }
    #[inline(always)]
    pub fn timed<T>(&self, allow: bool, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let (wait, held, (value, blocked)) = self.finish_sample(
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
    /// The site belongs to the scope closure; the measurement itself does not use it.
    #[inline(always)]
    pub fn compute_write<R>(&self, write: impl FnOnce(&mut S) -> R, _site: &Site) -> R {
        let (r, wait, held, allow) = {
            let allow = self.enabled;
            let write = write;
            let start = Instant::now();
            let guard = if let Some(t) = &self.tracking {
                t.writer.swap(nanos(t).max(1), Ordering::SeqCst);
                let guard = self.inner.write();
                t.writer.swap(0, Ordering::SeqCst);
                guard
            } else {
                self.inner.write()
            };
            let acquired = Instant::now();
            let wait = elapsed(start, acquired);
            let r = with_guard(guard, write);
            let held = elapsed(acquired, Instant::now());
            (r, wait, held, allow)
        };
        if allow && self.sample_writes {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        flush(&self.tracking);
        report_slow(wait + held);
        r
    }
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_write<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample_writes {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    /// Writer form that passes the timed result through the sampling step (0x4fcb590).
    #[inline(always)]
    pub fn compute_write_sampled<R>(&self, write: impl FnOnce(&mut S) -> R, _site: &Site) -> R {
        let allow = self.enabled;
        let (r, wait, held) = self.finish_write(allow, {
            let write = write;
            let start = Instant::now();
            let guard = if let Some(t) = &self.tracking {
                t.writer.swap(nanos(t).max(1), Ordering::SeqCst);
                let guard = self.inner.write();
                t.writer.swap(0, Ordering::SeqCst);
                guard
            } else {
                self.inner.write()
            };
            let acquired = Instant::now();
            let wait = elapsed(start, acquired);
            let r = sampler::with_guard(guard, write);
            let held = elapsed(acquired, Instant::now());
            (r, wait, held)
        });
        flush(&self.tracking);
        report_slow(wait + held);
        r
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

#[inline(always)]
pub fn read<S, T>(id: &Id, l: &Lock<S>, f: impl FnOnce(&S) -> T, site: &Site) -> T {
    scope(id, move || l.compute_read_at(f, site))
}

#[inline(never)]
fn enter<R, F: FnOnce() -> R>(run: F) -> R {
    run()
}

/// Outer scope that reaches the closure body through a pointer, as a caller in another codegen unit would.
pub fn outside<R, F: FnOnce() -> R>(run: F) -> R {
    black_box(enter::<R, F> as fn(F) -> R)(run)
}

/// Out-pointer form of the outer scope: the body writes its result into a caller-owned slot (rdi) and returns nothing.
#[inline(never)]
fn enter_into<R, F: FnOnce(&mut std::mem::ManuallyDrop<R>)>(out: &mut std::mem::ManuallyDrop<R>, run: F) {
    run(out)
}
pub fn outside_into<R, F: FnOnce(&mut std::mem::ManuallyDrop<R>)>(out: &mut std::mem::ManuallyDrop<R>, run: F) {
    black_box(enter_into::<R, F> as fn(&mut std::mem::ManuallyDrop<R>, F))(out, run);
}
