//! Profiled mutex. Wait and hold times are measured and the sampler advances; callers get the result alone.
use parking_lot::{Mutex, MutexGuard};
use std::{num::NonZeroUsize, time::Instant};

#[repr(C)]
pub struct Profile {
    pub opaque: [u64; 0x54],
    pub sample: u8,
}

#[repr(C)]
pub struct ProfiledMutex<T> {
    pub inner: Mutex<T>,
    pub profile: Profile,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

impl Profile {
    #[inline(always)]
    fn finish_sample<X>(&self, timed: X) -> X {
        if self.sample == 1 {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
}

impl<T> ProfiledMutex<T> {
    #[inline(always)]
    fn measure<R>(&self, f: impl FnOnce(MutexGuard<'_, T>) -> R) -> (R, f64, f64) {
        let start = Instant::now();
        let guard = self.inner.lock();
        let acquired = Instant::now();
        let wait = elapsed(start, acquired);
        let result = f(guard);
        let held = elapsed(acquired, Instant::now());
        (result, wait, held)
    }

    #[inline(always)]
    pub fn compute<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let (result, _wait, _held) = self.profile.finish_sample(self.measure(|mut guard| f(&mut guard)));
        result
    }
}
