//! The read side of `base/src/file_mod_time_tracker.rs`. Only the offsets of `value` and `error` are established.
use crate::limited_display::LimitedDisplay;
use report::{Fields, report};

#[repr(C)]
pub struct FileModTimeTracker<T> {
    head: [u64; 3],
    value: T,
    tail: [u64; 3],
    error: Option<anyhow::Error>,
}

impl<T> FileModTimeTracker<T> {
    /// Report a failed last load on every read and keep serving the last usable value.
    #[inline]
    pub fn value(&self) -> &T {
        if let Some(error) = &self.error {
            // The fields are built before the message.
            report(
                Fields(None, 0, 0, 0, 0, 0, 0),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!(
                        "Last load of FileModTimeTracker failed: {error}"
                    ))
                ),
            );
        }
        &self.value
    }
}
