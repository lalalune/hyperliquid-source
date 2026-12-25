//! Writer of the profiled lock variant that reports to a call counter (lock at +0x6a8, counter at +0xb20).
use crate::lock::{Site, Tracking};
use parking_lot::RwLock;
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

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}
#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[inline]
fn flush(tracking: &Option<Tracking>) {
    if let Some(t) = tracking {
        let mut samples = t.samples.lock();
        sampler::drain(&mut samples);
    }
}
impl<S> CLock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample_writes {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    #[inline(always)]
    pub fn compute_write<R>(&self, out: &mut std::mem::ManuallyDrop<R>, write: impl FnOnce(&mut S) -> R, site: &Site) {
        let site = *site;
        let allow = self.enabled;
        let (r, wait, held) = self.finish_sample(allow, {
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
        sampler::finish(&self.profile, &site, self.pair, wait, held);
        *out = std::mem::ManuallyDrop::new(r);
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

pub fn w_4fcac10(out: &mut std::mem::ManuallyDrop<Option<Out>>, owner: &CLock<Data>, l: &CLock<Data>, j: Job, site: &Site) {
    let write = move |g: &mut Data| install(&owner.pool[16], move || apply(j, g));
    crate::lock::outside_into(out, move |o| l.compute_write(o, write, site))
}
pub fn keep() {
    black_box(w_4fcac10 as *const ());
}
