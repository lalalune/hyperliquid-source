//! Stand-in for the node's `base` `FileModTimeTracker<T>`, as far as the limiter
//! inlines it. This is **not** a reconstruction of the tracker.
//!
//! Observed in node #115 (`0x175d250`, `0x175ceb0`): the tracker is 0x68 bytes, the
//! tracked value lives at `+0x18`, a non-null pointer-sized `Option` holding the last
//! load error lives at `+0x50`, and reading the value while that option is set logs
//! `Last load of FileModTimeTracker failed: {}` through an out-of-line sink.
//! The reload check is an out-of-line `#[track_caller]` function (`0x16e5ba0`, 640 B)
//! whose body is not reproduced: `reload_if_modified` below is a placeholder.

use node115_evm_rpc_base_log_stub::{location_line, warn};

/// Placeholder for the error type stored after a failed load (one non-null word).
pub type LoadError = Box<String>;

#[repr(C)]
pub struct FileModTimeTracker<T> {
    pub head: [usize; 3],
    pub value: T,
    pub middle: [usize; 3],
    pub last_error: Option<LoadError>,
    pub tail: [usize; 2],
}

impl<T> FileModTimeTracker<T> {
    /// Current value; logs when the last load failed.
    #[inline(always)]
    pub fn get(&self) -> &T {
        if let Some(error) = &self.last_error {
            warn!("Last load of FileModTimeTracker failed: {}", error);
        }
        &self.value
    }
}

impl FileModTimeTracker<super::ExpensiveCallLimiterConfig> {
    /// Placeholder body. Returns true when the tracked file was reloaded.
    #[inline(never)]
    #[track_caller]
    pub fn reload_if_modified(&mut self) -> bool {
        let line = location_line(core::panic::Location::caller());
        self.head[0] = self.head[0].wrapping_add(line as usize);
        self.head[0] & 1 == 0
    }
}
