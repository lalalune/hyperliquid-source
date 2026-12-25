//! The crit_msg_state configuration payload, rebuilt from node #115 0x15444d0.
//! Names are inferred. `cfg(neg_*)` selects the source controls of verify.py.

/// base/src/lazy_mutex.rs stand-in: a parking_lot mutex around an optional value created on first use.
pub mod lazy_mutex {
    use std::cell::UnsafeCell;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::Instant;

    /// Stand-in for parking_lot 0.12 RawMutex: the inlined fast paths and the two out-of-line slow paths
    /// (0x5bb59d0 and 0x5bb5650 in #115). A `None` timeout is passed as nanoseconds 1,000,000,000.
    pub struct RawMutex {
        state: AtomicU8,
    }
    unsafe extern "Rust" {
        #[cfg_attr(not(neg_warm_slow), cold)]
        safe fn parking_lot_lock_slow(m: &RawMutex, timeout: Option<Instant>) -> bool;
        #[cfg_attr(not(neg_warm_slow), cold)]
        safe fn parking_lot_unlock_slow(m: &RawMutex, force_fair: bool);
    }
    impl RawMutex {
        #[inline]
        fn lock(&self) {
            if self.state.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
                parking_lot_lock_slow(self, None);
            }
        }
        #[inline]
        fn unlock(&self) {
            if self.state.compare_exchange(1, 0, Ordering::Release, Ordering::Relaxed).is_ok() {
                return;
            }
            parking_lot_unlock_slow(self, false);
        }
    }

    /// The lock byte comes first and the value follows at +8, as in lock_api::Mutex.
    #[cfg_attr(not(neg_mutex_order), repr(C))]
    pub struct Mutex<T> {
        raw: RawMutex,
        data: UnsafeCell<T>,
    }
    unsafe impl<T: Send> Sync for Mutex<T> {}
    pub struct Guard<'a, T> {
        m: &'a Mutex<T>,
    }
    impl<T> Mutex<T> {
        #[inline]
        pub fn lock(&self) -> Guard<'_, T> {
            self.raw.lock();
            Guard { m: self }
        }
    }
    impl<T> Drop for Guard<'_, T> {
        #[inline]
        fn drop(&mut self) {
            self.m.raw.unlock();
        }
    }
    impl<T> std::ops::Deref for Guard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            unsafe { &*self.m.data.get() }
        }
    }
    impl<T> std::ops::DerefMut for Guard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            unsafe { &mut *self.m.data.get() }
        }
    }

    /// The lazy mutex object at 0x64efeb8: initializer +0x00, name +0x08, lock identity +0x18, lock +0x48 and
    /// the optional value +0x50.
    #[repr(C)]
    pub struct LazyMutex<T> {
        pub init: fn() -> T,
        pub name: &'static str,
        pub id: [u64; 6],
        pub value: Mutex<Option<T>>,
    }

    impl<T> LazyMutex<T> {
        /// Lock, create the value on first use and run `f` on it.
        #[inline]
        pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            let mut value = self.value.lock();
            f(value.get_or_insert_with(self.init))
        }
    }

    /// The payload of the lazy mutex run 0x14c2b50: the caller's closure and, at +0x50, the object.
    #[repr(C)]
    pub struct Tracked<'a, T, F> {
        pub payload: F,
        pub owner: &'a LazyMutex<T>,
    }

    impl<T, F: FnOnce(&mut T)> Tracked<'_, T, F> {
        /// 0x15444d0 for the configure closure.
        #[inline(never)]
        pub fn call(self) {
            self.owner.with(self.payload)
        }
    }

    /// Build device, not recovered code. In the large #115 unit the drop glue of `Option<String>` also has
    /// its address taken (a `dyn` vtable). That keeps LLVM from promoting its argument, so the cleanup of
    /// the two moved strings keeps the separate "None" and "empty" tests seen at 0x154492e..0x1544953.
    #[cfg(not(neg_no_vtable))]
    #[inline(never)]
    pub fn boxed(v: Option<String>) -> Box<dyn std::any::Any> {
        Box::new(v)
    }
}

/// base/src/crit_msg.rs stand-in: the state value and the closure the configure body 0x150ad00 runs on it.
pub mod crit_msg {
    use crate::lazy_mutex::{LazyMutex, Tracked};
    pub use chain::Chain;

    /// The 0x198-byte state value. Only the fields this payload writes are typed.
    #[repr(C)]
    pub struct State {
        pub label: String,
        pub tag: String,
        pub trackers: [u64; 24],
        pub first: Option<String>,
        pub second: Option<String>,
        pub tables: [u64; 14],
        pub is_production: bool,
        pub crash_on_crit: bool,
    }

    impl State {
        #[inline]
        fn check(&self) {
            assert!(!(self.is_production && self.crash_on_crit));
        }
    }

    /// The part of the configure body 0x150ad00 after the address lookup. The closure captures the two
    /// strings by value and the role, chain and both addresses by reference.
    #[inline(never)]
    pub fn configure(role: &str, chain: Chain, ip_a: String, ip_b: String, first: Option<String>,
                     second: Option<String>, owner: &LazyMutex<State>) {
        let payload = |state: &mut State| {
            state.is_production = true;
            state.label = format!("{role} chain={chain} ips=[{ip_a} {ip_b}]");
            state.first = first;
            state.second = second;
            #[cfg(not(neg_check_late))]
            state.check();
            state.tag = role.to_string().replace(' ', "_");
            #[cfg(neg_check_late)]
            state.check();
        };
        Tracked { payload, owner }.call();
    }
}
