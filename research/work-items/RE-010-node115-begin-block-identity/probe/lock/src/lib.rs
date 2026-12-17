//! One-byte mutex with the call shape of parking_lot: inline fast paths, outlined slow paths.
use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU8, Ordering::*};
use std::time::Instant;

pub struct RawMutex {
    state: AtomicU8,
}

impl RawMutex {
    #[inline]
    fn lock(&self) {
        if self.state.compare_exchange_weak(0, 1, Acquire, Relaxed).is_err() {
            self.lock_slow(None);
        }
    }

    #[inline]
    fn unlock(&self) {
        if self.state.compare_exchange(1, 0, Release, Relaxed).is_ok() {
            return;
        }
        self.unlock_slow(false);
    }

    #[cold]
    #[inline(never)]
    fn lock_slow(&self, until: Option<Instant>) -> bool {
        while self.state.swap(2, Acquire) != 0 {
            if until.is_some_and(|t| Instant::now() > t) {
                return false;
            }
            std::thread::yield_now();
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn unlock_slow(&self, fair: bool) {
        self.state.store(0, Release);
        if fair {
            std::thread::yield_now();
        }
    }
}

#[repr(C)]
pub struct Mutex<T> {
    raw: RawMutex,
    data: UnsafeCell<T>,
}

// SAFETY: `raw` gives exclusive access to `data`.
unsafe impl<T: Send> Sync for Mutex<T> {}
unsafe impl<T: Send> Send for Mutex<T> {}

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
}

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Mutex { raw: RawMutex { state: AtomicU8::new(0) }, data: UnsafeCell::new(value) }
    }

    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.raw.lock();
        MutexGuard { mutex: self }
    }
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.mutex.raw.unlock();
    }
}
