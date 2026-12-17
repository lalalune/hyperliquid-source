//! File reload path at 0x57d2c90. The caller supplies the value decoder
//! and the destination for diagnostics.
use crate::cadence::FlushGate;
use crate::time::{NaiveDateTime, modified_time};
use std::fmt;

/// The last successfully loaded whole-second UTC timestamp.
#[derive(Clone, Debug)]
pub struct FileModTimeTracker {
    modified: NaiveDateTime,
}

impl FileModTimeTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            modified: chrono::DateTime::UNIX_EPOCH.naive_utc(),
        }
    }

    /// Observe the stamp of an already successful load, in Unix nanoseconds.
    /// Unrepresentable, equal and earlier stamps leave the tracker alone.
    pub fn observe(&mut self, mtime_ns: u128) -> bool {
        let Ok(seconds) = u32::try_from(mtime_ns / 1_000_000_000) else {
            return false;
        };
        let stamp = chrono::DateTime::from_timestamp(i64::from(seconds), 0)
            .unwrap()
            .naive_utc();
        if stamp <= self.modified {
            return false;
        }
        self.modified = stamp;
        true
    }
}

impl Default for FileModTimeTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct TrackedFile<T> {
    path: String,
    value: T,
    checks: FlushGate,
    error: Option<anyhow::Error>,
    tracker: FileModTimeTracker,
}

impl<T> TrackedFile<T> {
    /// Start with a default value and the epoch. The interval must be finite
    /// and nonnegative. File creation and initial loading belong to the caller.
    pub fn new(path: String, value: T, interval_seconds: f64) -> Option<Self> {
        Some(Self {
            path,
            value,
            checks: FlushGate::with_interval(interval_seconds)?,
            error: None,
            tracker: FileModTimeTracker::new(),
        })
    }

    pub fn last_error(&self) -> Option<&anyhow::Error> {
        self.error.as_ref()
    }

    /// Report the previous failure while retaining the last usable value.
    pub fn value(&self, report: impl FnOnce(fmt::Arguments<'_>)) -> &T {
        if let Some(error) = &self.error {
            report(format_args!(
                "Last load of FileModTimeTracker failed: {error}"
            ));
        }
        &self.value
    }

    /// A metadata error consumes the check but preserves any earlier load
    /// failure. A failed decode leaves the newer file eligible for retry.
    pub fn reload_if_changed(
        &mut self,
        now: &NaiveDateTime,
        load: impl FnOnce(&str) -> anyhow::Result<T>,
        report: impl FnOnce(fmt::Arguments<'_>),
    ) -> bool {
        if !self.checks.tick(now) {
            return false;
        }
        let Ok(stamp) = modified_time(&self.path) else {
            return false;
        };
        if stamp <= self.tracker.modified {
            return false;
        }
        match load(&self.path) {
            Ok(value) => {
                self.value = value;
                self.tracker.modified = stamp;
                self.error = None;
                let _ = crate::build_mode::cached_arguments();
                true
            }
            Err(error) => {
                report(format_args!(
                    "Error updating FileModTimeTracker for {}: {error}",
                    self.path
                ));
                self.error = Some(error);
                false
            }
        }
    }
}
