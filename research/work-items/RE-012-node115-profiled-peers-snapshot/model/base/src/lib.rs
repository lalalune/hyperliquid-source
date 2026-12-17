//! Clean-room stand-ins for the base crate types read by 0x4fbb630.
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

#[derive(Clone, Debug)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct LimitedDisplay<T>(pub T);

impl<T: fmt::Display> fmt::Display for LimitedDisplay<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, std::hint::black_box(f))
    }
}

#[repr(C)]
pub struct Gate {
    pub interval: f64,
    pub last: Option<(i32, u32, u32)>,
}

#[repr(C)]
pub struct TrackedFile<T> {
    pub path: String,
    pub value: T,
    pub checks: Gate,
    pub error: Option<anyhow::Error>,
    pub modified: (i32, u32, u32),
}

impl<T> TrackedFile<T> {
    #[inline(never)]
    #[track_caller]
    pub fn reload_if_changed(&mut self) -> bool {
        std::hint::black_box((&mut *self, std::panic::Location::caller()));
        false
    }

    #[inline]
    pub fn value(&self) -> &T {
        if let Some(error) = &self.error {
            logs::report(
                logs::LogFields::default(),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!("Last load of FileModTimeTracker failed: {error}"))
                ),
            );
        }
        &self.value
    }
}

/// Opaque shared payload kept behind an Arc in the connection state (layout unknown).
pub struct Shared {
    pub words: [u64; 4],
    pub name: String,
}

#[inline(never)]
pub fn release_shared(shared: std::sync::Arc<Shared>) {
    drop(std::hint::black_box(shared));
}
