//! Independent Rust 1.95.0 reconstruction of three uncovered profiled-mutex FDEs
//! in Linux x86-64 node #115:
//! - `0x4fbc3c0..0x4fbc591` (`465 B`, `node-runtime`): batch map-remove + saturating max update
//! - `0x4fbc5a0..0x4fbc7d2` (`562 B`, `node-runtime`): `ProfiledMutex<Arc<T>>::replace`
//! - `0x2a35190..0x2a353c2` (`562 B`, `evm-rpc`): `ProfiledMutex<Arc<T>>::replace`
#![forbid(unsafe_code)]

use parking_lot::{Mutex, MutexGuard};
use sampler::{OpaqueA, OpaqueB};
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

/// Profiled `parking_lot::Mutex` layout observed on node #115:
/// `inner` at `+0x0`, opaque diagnostic fields (`0x2c8` B), sample flag at `+0x2c8 + size_of::<Mutex<S>>()`.
#[repr(C)]
pub struct ProfiledMutex<S> {
    pub inner: Mutex<S>,
    pub rest: [u64; 89],
    pub sample: u8,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

#[inline(always)]
fn measure<S, R>(m: &ProfiledMutex<S>, f: impl FnOnce(MutexGuard<'_, S>) -> R) -> (R, f64, f64) {
    let start = Instant::now();
    let guard = m.inner.lock();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (r, wait, held)
}

impl<S> ProfiledMutex<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, timed: X) -> X {
        if self.sample == 1 {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    #[inline(always)]
    pub fn compute_lock<R>(&self, f: impl FnOnce(&mut S) -> R) -> R {
        let (r, _wait, _held) = self.finish_sample(measure(self, |mut guard| f(&mut guard)));
        r
    }
}

/// Target `0x4fbc5a0..0x4fbc7d2` (`562 B`, `node-runtime`): swap guarded `Arc` and return previous.
#[inline(never)]
pub fn target_4fbc5a0(m: &ProfiledMutex<Arc<OpaqueA>>, new_val: Arc<OpaqueA>) -> Arc<OpaqueA> {
    m.compute_lock(|guard| std::mem::replace(guard, new_val))
}

/// Target `0x2a35190..0x2a353c2` (`562 B`, `evm-rpc`): swap guarded `Arc` and return previous.
#[inline(never)]
pub fn target_2a35190(m: &ProfiledMutex<Arc<OpaqueB>>, new_val: Arc<OpaqueB>) -> Arc<OpaqueB> {
    m.compute_lock(|guard| std::mem::replace(guard, new_val))
}

#[repr(C)]
pub struct MapStandin(pub [u64; 4]);

#[inline(never)]
pub fn map_remove(m: &mut MapStandin, k: &[u8; 40]) -> Option<u64> {
    let w = black_box((m, k)).0.0;
    assert!(w[3] != 0xdead);
    if w[0] == 1 {
        Some(w[1])
    } else {
        None
    }
}

#[repr(C)]
pub struct BatchInner {
    pub pad: [u64; 2],
    pub items: Vec<[u8; 40]>,
}

#[repr(C)]
pub struct BatchWrap {
    pub pad: u64,
    pub inner: Box<BatchInner>,
}

#[repr(C)]
pub struct Env4fbc3c0<'a> {
    pub mutex: &'a ProfiledMutex<MapStandin>,
    pub batch: &'a BatchWrap,
    pub max_val: &'a mut u64,
}

/// Target `0x4fbc3c0..0x4fbc591` (`465 B`, `node-runtime`): remove batch keys and update max height.
#[inline(never)]
pub fn target_4fbc3c0(env: &mut Env4fbc3c0<'_>) {
    let mutex = env.mutex;
    let batch = env.batch;
    let max_val = &mut *env.max_val;
    let items = &batch.inner.items;
    mutex.compute_lock(|map| {
        for item in items {
            if let Some(v) = map_remove(map, item) {
                *max_val = (*max_val).max(v.saturating_add(1));
            }
        }
    });
}

fn main() {
    sampler::keep_arc_drops(
        black_box(Arc::new(OpaqueA([0; 8]))),
        black_box(Arc::new(OpaqueB([0; 6]))),
    );
    let m1 = black_box(ProfiledMutex {
        inner: Mutex::new(Arc::new(OpaqueA([0; 8]))),
        rest: [0; 89],
        sample: black_box(0),
    });
    black_box(target_4fbc5a0(&m1, black_box(Arc::new(OpaqueA([1; 8])))));

    let m2 = black_box(ProfiledMutex {
        inner: Mutex::new(Arc::new(OpaqueB([0; 6]))),
        rest: [0; 89],
        sample: black_box(0),
    });
    black_box(target_2a35190(&m2, black_box(Arc::new(OpaqueB([2; 6])))));

    let m3 = black_box(ProfiledMutex {
        inner: Mutex::new(MapStandin([0; 4])),
        rest: [0; 89],
        sample: black_box(0),
    });
    let bw = black_box(BatchWrap {
        pad: 0,
        inner: Box::new(BatchInner {
            pad: [0; 2],
            items: Vec::new(),
        }),
    });
    let mut mv = black_box(0u64);
    let mut env = Env4fbc3c0 {
        mutex: &m3,
        batch: &bw,
        max_val: &mut mv,
    };
    target_4fbc3c0(black_box(&mut env));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_replace_swaps_and_returns_previous_value() {
        let m = ProfiledMutex {
            inner: Mutex::new(Arc::new(OpaqueA([11; 8]))),
            rest: [0; 89],
            sample: 0,
        };
        let old = target_4fbc5a0(&m, Arc::new(OpaqueA([22; 8])));
        assert_eq!(old.0[0], 11);
        assert_eq!(m.inner.lock().0[0], 22);

        let mb = ProfiledMutex {
            inner: Mutex::new(Arc::new(OpaqueB([33; 6]))),
            rest: [0; 89],
            sample: 1,
        };
        let old_b = target_2a35190(&mb, Arc::new(OpaqueB([44; 6])));
        assert_eq!(old_b.0[0], 33);
        assert_eq!(mb.inner.lock().0[0], 44);
    }

    #[test]
    fn batch_remove_updates_max_with_saturating_increment() {
        let m = ProfiledMutex {
            inner: Mutex::new(MapStandin([1, u64::MAX, 0, 0])),
            rest: [0; 89],
            sample: 0,
        };
        let bw = BatchWrap {
            pad: 0,
            inner: Box::new(BatchInner {
                pad: [0; 2],
                items: vec![[7u8; 40]],
            }),
        };
        let mut max_val = 5u64;
        let mut env = Env4fbc3c0 {
            mutex: &m,
            batch: &bw,
            max_val: &mut max_val,
        };
        target_4fbc3c0(&mut env);
        assert_eq!(max_val, u64::MAX);
    }

    #[test]
    fn batch_remove_ignores_absent_entries_and_preserves_higher_max() {
        let m = ProfiledMutex {
            inner: Mutex::new(MapStandin([0, 99, 0, 0])),
            rest: [0; 89],
            sample: 1,
        };
        let bw = BatchWrap {
            pad: 0,
            inner: Box::new(BatchInner {
                pad: [0; 2],
                items: vec![[3u8; 40], [4u8; 40]],
            }),
        };
        let mut max_val = 42u64;
        let mut env = Env4fbc3c0 {
            mutex: &m,
            batch: &bw,
            max_val: &mut max_val,
        };
        target_4fbc3c0(&mut env);
        assert_eq!(max_val, 42);
    }
}
