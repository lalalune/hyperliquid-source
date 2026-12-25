//! Model of the log-state configure payload, node #115 0x1544b00 (2,184 B, equal outside relocations).
//! Names are inferred. Research only: the cfgs `neg_*` select the source controls of verify.py.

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
        #[cold]
        safe fn parking_lot_lock_slow(m: &RawMutex, timeout: Option<Instant>) -> bool;
        #[cold]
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
    #[repr(C)]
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
            // One statement: the callee `f` is moved before the lock is taken, as the stack copy
            // at 0x1544b11..0x1544b38 and the lock_slow cleanup 0x1545284 require. The sibling
            // 0x15444d0 rebuilds byte-identically with this spelling as well.
            f(self.value.lock().get_or_insert_with(self.init))
        }
    }

    /// The payload of the lazy mutex run 0x14c2b50: the caller's closure and, at +0x50, the object.
    #[repr(C)]
    pub struct Tracked<'a, T, F> {
        pub payload: F,
        pub owner: &'a LazyMutex<T>,
    }

    impl<T, F: FnOnce(&mut T)> Tracked<'_, T, F> {
        /// 0x15444d0 for the crit_msg configure closure, 0x1544b00 for the log one. The callee is
        /// evaluated first, so the 0x50-byte closure is copied (0x1544b11..0x1544b3d) before the owner
        /// is loaded (0x1544b3d). Going through `with` loads the owner first; 0x15444d0 is equal either way.
        #[inline(never)]
        pub fn call(self) {
            #[cfg(not(neg_owner_first))]
            (self.payload)(self.owner.value.lock().get_or_insert_with(self.owner.init));
            #[cfg(neg_owner_first)]
            self.owner.with(self.payload)
        }
    }

    /// Build device, not recovered code, shared with RE-001-i3906-dec24-crit-msg-payload: in the large
    /// #115 unit the drop glue of `Option<String>` also has its address taken (a `dyn` vtable).
    #[inline(never)]
    pub fn boxed(v: Option<String>) -> Box<dyn std::any::Any> {
        Box::new(v)
    }
}

/// base/src/c_guard.rs stand-in; the same semantics are in src/node115-base/src/guards.rs.
///
/// The guarded value is a plain `T` (`Option<LogSettings>` here), so `set` compares `T` with `T`. Inside
/// the generic `set` that is an unresolved `<T as PartialEq>::eq` that MIR inlining cannot expand. The
/// `Option` comparison is therefore inlined later by LLVM, as the branch-free `sete; sete; or; and` at
/// 0x1544f36..0x1544f4c whose flags the second comparison reuses (0x1544f99, 0x1544fa6).
pub mod c_guard {
    use std::fmt::Debug;

    pub struct CGuard<T> {
        pub val: T,
        pub n_set: u64,
        pub frozen: bool,
    }

    #[cfg(not(neg_option_val))]
    impl<T: PartialEq + Debug> CGuard<T> {
        #[inline]
        pub fn set(&mut self, val: T) {
            if val == self.val {
                return;
            }
            assert!(!self.frozen, "{}, {:?}", self.n_set, self.val);
            if self.n_set != 0 {
                assert_eq!(val, self.val, "{:?}, {:?}", val, self.val);
            } else {
                self.val = val;
            }
            self.n_set += 1;
            assert!(self.n_set <= 100, "CGuard was set too many times");
        }
    }

    /// Control: the earlier model, `set` on an `Option<T>` value. `Option<T>::eq` then resolves in the
    /// generic body, and MIR inlining expands it into branches (2,200 B).
    #[cfg(neg_option_val)]
    impl<T: PartialEq + Debug> CGuard<Option<T>> {
        #[inline]
        pub fn set(&mut self, val: Option<T>) {
            if val == self.val {
                return;
            }
            assert!(!self.frozen, "{}, {:?}", self.n_set, self.val);
            if self.n_set != 0 {
                assert_eq!(val, self.val, "{:?}, {:?}", val, self.val);
            } else {
                self.val = val;
            }
            self.n_set += 1;
            assert!(self.n_set <= 100, "CGuard was set too many times");
        }
    }
}

/// base/src/log/state.rs stand-in.
pub mod log {
    use crate::c_guard::CGuard;
    use crate::lazy_mutex::{LazyMutex, Tracked};
    use std::collections::HashMap;
    use std::sync::Arc;

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub enum Level {
        Error,
        Warn,
        Info,
        Debug,
        Trace,
    }

    /// Field names and order from the derived Debug 0x15528b0.
    #[derive(Clone, Debug, PartialEq)]
    pub struct LogSettings {
        pub level: Level,
        pub err_fln: Option<String>,
        pub stdout_fln: Option<String>,
        pub throttle: bool,
        pub log_to_stdout: bool,
        pub n_overflow_files: u32,
        pub custom_dir: Option<String>,
    }

    pub struct Sink {
        pub files: Vec<String>,
    }

    /// With the 24-byte key each 0x50-byte bucket holds one owned Vec at +0x18 (0x1553530).
    pub struct Entry {
        pub spans: Vec<[u32; 3]>,
        pub tail: [u64; 4],
    }

    /// The 0x88-byte logger. Declaration order gives the drop order at 0x1544e43..0x1544ecb
    /// (handle, settings, table); the layout keeps the settings at +0x00.
    pub struct Logger {
        pub sink: Arc<Sink>,
        pub settings: LogSettings,
        pub table: Option<HashMap<[u64; 3], Entry>>,
    }

    impl Logger {
        /// Crate-private, so the call at 0x1544e04 is direct. The body is a stand-in.
        #[inline(never)]
        fn new(settings: LogSettings) -> Logger {
            let files = settings.err_fln.iter().cloned().collect();
            Logger { sink: Arc::new(Sink { files }), settings, table: None }
        }
    }

    /// Build device, not recovered code: a second owner of the table drop in the unit, so that
    /// LLVM keeps it out of line as 0x1553530 and knows it cannot unwind.
    #[inline(never)]
    pub fn reset(logger: &mut Logger) {
        logger.table = None;
    }

    /// The 0xe8-byte state value; initializer 0x150c1e0 writes None, 0, false and None.
    pub struct State {
        pub settings: CGuard<Option<LogSettings>>,
        pub logger: Option<Logger>,
    }

    #[inline(never)]
    pub fn configure(settings: LogSettings, owner: &LazyMutex<State>) {
        let payload = move |state: &mut State| {
            if let Some(logger) = &state.logger {
                assert_eq!(logger.settings, settings, "{:?}, {:?}", logger.settings, settings);
            } else {
                state.logger = Some(Logger::new(settings.clone()));
            }
            state.settings.set(Some(settings));
        };
        Tracked { payload, owner }.call();
    }
}
