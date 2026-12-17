//! Runtime guards and EMA tracker grounded in node #115 `base/src/{c_guard,singleton_set,ema_tracker}.rs`.

use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Single-initialization guard mirroring `base/src/c_guard.rs` (`"CGuard was set too many times"`).
#[derive(Debug, Default)]
pub struct CGuard<T> {
    inner: OnceLock<T>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlreadySetError;

impl<T> CGuard<T> {
    pub const fn new() -> Self {
        Self {
            inner: OnceLock::new(),
        }
    }

    pub fn try_set(&self, value: T) -> Result<(), AlreadySetError> {
        self.inner.set(value).map_err(|_| AlreadySetError)
    }

    pub fn set(&self, value: T) {
        if self.inner.set(value).is_err() {
            panic!("CGuard was set too many times");
        }
    }

    pub fn get(&self) -> Option<&T> {
        self.inner.get()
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
