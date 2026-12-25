//! Runtime guards and EMA tracker grounded in node #115 `base/src/{c_guard,singleton_set,ema_tracker}.rs`.

use std::collections::BTreeSet;
use std::fmt::Debug;

/// Most changing sets a guard accepts (`cmp rcx, 0x64; jae` at node #115 `0x1544fff`).
pub const CGUARD_MAX_SETS: u64 = 100;

/// Value guard of `base/src/c_guard.rs`. In node #115 its `set` is inlined into the log-settings
/// configure payload `0x1544b00`, which holds a `CGuard<Option<LogSettings>>` at +0x00 of the log
/// state: the value at +0x00, the set count a `u64` at +0x50 and the frozen flag a `bool` at +0x58.
/// The initializer `0x150c1e0` writes None, 0 and false.
///
/// The guarded value is a plain `T`, so `set` compares `T` with `T`. The rebuild of `0x1544b00`
/// (RE-001-i3906-dec25-log-state-cguard) is equal outside relocations only with this shape; an
/// `Option<T>` field gives a different `Option` comparison (2,200 B against the 2,184-byte FDE).
///
/// A set equal to the held value does nothing. Otherwise the guard must not be frozen. The first
/// changing set stores the value and counts it. Any later changing set reaches the `assert_eq!`
/// with a differing value and panics. Through `set` the count therefore stays at most 1, and the
/// 100-set check (kept as compiled) cannot fire on this path.
#[derive(Debug, Default)]
pub struct CGuard<T> {
    val: T,
    n_set: u64,
    frozen: bool,
}

impl<T> CGuard<T> {
    /// Assumption: #115 shows only the log state, created with `None`; a general initial value is
    /// not observed.
    pub const fn new(val: T) -> Self {
        Self {
            val,
            n_set: 0,
            frozen: false,
        }
    }

    pub fn get(&self) -> &T {
        &self.val
    }

    /// Changing sets accepted so far.
    pub fn n_set(&self) -> u64 {
        self.n_set
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Assumption: #115 reads the flag at `0x1544f7e`, but its writer has not been located. This
    /// setter only lets the established panic be exercised.
    pub fn freeze(&mut self) {
        self.frozen = true;
    }
}

impl<T: PartialEq + Debug> CGuard<T> {
    /// The checks keep the order of `0x1544eed..0x1545013`. The panic locations are c_guard.rs
    /// 25:9, 27:13, 31:9 and 32:9. The messages use the template `"{}, {}"` at `0x43565c` and
    /// the literal at `0x466fc5`.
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
        assert!(self.n_set <= CGUARD_MAX_SETS, "CGuard was set too many times");
    }
}

/// Unique-registration set mirroring `base/src/singleton_set.rs`
/// (`0x1560ab0..0x1560e2f`, `"SingletonSet could not register "`).
#[derive(Clone, Debug, Default)]
pub struct SingletonSet {
    names: BTreeSet<String>,
}

impl SingletonSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_register(&mut self, name: impl Into<String>) -> Result<(), String> {
        let key = name.into();
        if self.names.insert(key.clone()) {
            Ok(())
        } else {
            Err(format!("SingletonSet could not register {key}"))
        }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

mod ema;
mod latency;
pub use ema::{EmaTracker, TimedEma};
pub use latency::{LatencyFault, LatencyLimits, latency_fault};
