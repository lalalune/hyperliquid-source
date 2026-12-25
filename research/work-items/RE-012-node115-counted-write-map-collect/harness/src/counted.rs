//! Write path of the profiled lock that reports to a call counter (raw lock at +0x6a8, counter at +0xb20).
use crate::lock::{Id, Site, Tracking, elapsed, nanos, scope};
use parking_lot::{RwLock, RwLockWriteGuard};
use std::{hint::black_box, num::NonZeroUsize, sync::Arc, sync::atomic::Ordering, time::Instant};

#[repr(C)]
pub struct CLock<S> {
    pub head: [u64; 3],
    pub pair: (u64, u64),
    pub tracking: Option<Tracking>,
    pub middle: [u64; 89],
    pub sample_writes: bool,
    pub rest: [u64; 84],
    pub sample: bool,
    pub inner: RwLock<S>,
    pub profile: sampler::Profile,
    pub enabled: bool,
    pub pool: &'static [u64; 17],
}
pub type Data = [u64; 142];
const _: () = assert!(std::mem::offset_of!(CLock<Data>, profile) == 0xb20);
const _: () = assert!(std::mem::offset_of!(CLock<Data>, pool) == 0xb48);

/// One timed operation.
struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}
/// Times an acquisition and the work under it.
#[inline(always)]
fn clocked<G, R>(acquire: impl FnOnce() -> G, work: impl FnOnce(G) -> R) -> Timed<R> {
    let start = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let value = work(guard);
    let held = elapsed(acquired, Instant::now());
    Timed { wait, held, value }
}
impl<S> CLock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample_writes {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    /// With tracking the time at which the writer began to wait is published while it waits.
    #[inline(always)]
    fn exclusive(&self) -> RwLockWriteGuard<'_, S> {
        if let Some(t) = &self.tracking {
            t.writer.swap(nanos(t).max(1), Ordering::SeqCst);
            let guard = self.inner.write();
            t.writer.swap(0, Ordering::SeqCst);
            guard
        } else {
            self.inner.write()
        }
    }
    /// Writes under the lock, inside the outer lock scope. The drain of the samples stands in the scope closure itself:
    /// in a function of its own it brings one more terminate block.
    #[inline(always)]
    pub fn compute_write<R>(&self, id: &Id, write: impl FnOnce(&mut S) -> R, site: &Site) -> R {
        scope(id, move || {
            let lock = self;
            let write = write;
            let site = *site;
            let allow = lock.enabled;
            // The measurement is passed on directly: a named one would get a stack slot of its own.
            let Timed { wait, held, value } = lock.finish_sample(
                allow,
                clocked(|| lock.exclusive(), |mut guard: RwLockWriteGuard<'_, S>| write(&mut guard)),
            );
            if let Some(t) = &lock.tracking {
                let mut samples = t.samples.lock();
                sampler::drain(&mut samples);
            }
            sampler::finish(&lock.profile, &site, lock.pair, wait, held);
            value
        })
    }
}

macro_rules! opq { ($($n:ident $w:expr;)*) => { $(
  pub struct $n(pub [u64;$w]);
  impl Drop for $n { #[inline(never)] fn drop(&mut self){ if black_box(false){ panic!() } black_box(&mut self.0); } } )* } }
opq! { Y 3; ShU 3; }
#[repr(C)]
pub struct Job { pub v: Vec<Vec<Y>>, pub t: [u64; 7] }
pub struct Out { pub x: std::num::NonZeroU64, pub a: Arc<ShU>, pub s: String }

/// Stand-in for the rayon registry entry 0x59ec200 (in_worker): takes the job closure by pointer.
#[inline(never)]
pub fn install<R, F: FnOnce() -> R>(registry: &u64, f: F) -> R {
    assert!(*black_box(registry) != 9);
    f()
}
#[inline(always)]
fn apply(j: Job, s: &mut Data) -> Option<Out> {
    let n = black_box((&j, s)).0.v.len();
    if n == 0 { None } else { Some(Out { a: Arc::new(ShU([j.t[1]; 3])), s: String::new(), x: std::num::NonZeroU64::new(j.t[0] | 1).unwrap() }) }
}

#[inline(never)]
pub fn w_4fcac10(id: &Id, owner: &CLock<Data>, lock: &CLock<Data>, job: Job, site: &Site) -> Option<Out> {
    lock.compute_write(id, move |data: &mut Data| install(&owner.pool[16], move || apply(job, data)), site)
}
pub fn keep() {
    black_box(w_4fcac10 as *const ());
}
