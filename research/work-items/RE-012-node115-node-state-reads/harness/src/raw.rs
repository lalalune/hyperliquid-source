//! The raw reader-writer lock behind functions of another codegen unit. The acquisition has no inline hint, and a release
//! calls one more function of this unit; so both are inlined completely only after ThinLTO has imported them.
#![allow(unsafe_code)]
use lock_api::RawRwLock as _;

pub struct Raw(parking_lot::RawRwLock);

// SAFETY: every operation is handed to the lock of parking_lot.
unsafe impl lock_api::RawRwLock for Raw {
    #[allow(clippy::declare_interior_mutable_const)]
    const INIT: Raw = Raw(parking_lot::RawRwLock::INIT);
    type GuardMarker = lock_api::GuardNoSend;
    fn lock_shared(&self) {
        self.0.lock_shared()
    }
    fn try_lock_shared(&self) -> bool {
        self.0.try_lock_shared()
    }
    #[inline]
    unsafe fn unlock_shared(&self) {
        self.released();
        // SAFETY: as required of the caller.
        unsafe { self.0.unlock_shared() }
    }
    fn lock_exclusive(&self) {
        self.0.lock_exclusive()
    }
    fn try_lock_exclusive(&self) -> bool {
        self.0.try_lock_exclusive()
    }
    unsafe fn unlock_exclusive(&self) {
        // SAFETY: as required of the caller.
        unsafe { self.0.unlock_exclusive() }
    }
}
impl Raw {
    /// Compiles to nothing. Before ThinLTO its call raises the cost of a release above the limit for cold calls.
    pub fn released(&self) {
        assert!(!std::ptr::from_ref(self).is_null());
        assert!(!std::ptr::from_ref(self).cast::<u8>().is_null());
    }
}
pub type RwLock<T> = lock_api::RwLock<Raw, T>;
pub type RwLockReadGuard<'a, T> = lock_api::RwLockReadGuard<'a, Raw, T>;
