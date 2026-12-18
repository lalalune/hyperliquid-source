//! MIT profiled mutex model from RE-012-node115-profiled-peers-snapshot.
use parking_lot::{Mutex, MutexGuard};
use std::time::Instant;

#[repr(C)]
pub struct Profile {
    pub opaque: [u64; 0x59],
    pub sample_timing: bool,
}

#[repr(C)]
pub struct ProfiledMutex<T> {
    pub inner: Mutex<T>,
    pub profile: Profile,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() {
        seconds
    } else {
        0.0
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
    fn timed<R>(&self, f: impl FnOnce(&mut T) -> R) -> (R, f64, f64) {
        let measured = self.measure(|mut guard| f(&mut guard));
        self.profile
            .finish_sample(true, sampler::sample_one_in, measured)
    }
}

impl Profile {
    pub fn finish_sample<X>(
        &self,
        allow: bool,
        draw: impl FnOnce(std::num::NonZeroUsize) -> bool,
        timed: X,
    ) -> X {
        if allow && self.sample_timing {
            let _ = draw(std::num::NonZeroUsize::new(50).unwrap());
        }
        timed
    }
}

impl ProfiledMutex<sampler::Limiter> {
    #[inline(never)]
    pub fn compute(&self, alternate: &bool) -> (std::sync::Arc<sampler::Semaphore>, f64) {
        let alternate = *alternate;
        let (result, _wait, _held) = self.timed(|state| sampler::select(state, alternate));
        result
    }
}
