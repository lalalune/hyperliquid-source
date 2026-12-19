//! File reload path at 0x57d2c90. The caller supplies the value decoder
//! and the destination for diagnostics.
use crate::cadence::FlushGate;
use crate::limited_display::LimitedDisplay;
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

    /// Load a configuration watcher from its resolved path. Both #115
    /// constructors (0x2c7ee90 and 0x2c7f100) sample the modification time
    /// before calling the loader and leave the five-second gate unprimed.
    ///
    /// # Errors
    /// Propagates metadata and decoder failures before publishing a watcher.
    pub fn load_config(
        path: String,
        load: impl FnOnce(&str) -> anyhow::Result<T>,
    ) -> anyhow::Result<Self> {
        let modified = modified_time(&path)?;
        let value = load(&path)?;
        let _ = crate::build_mode::cached_arguments();
        let mut file = Self::new(path, value, 5.0).expect("valid config check interval");
        file.tracker.modified = modified;
        Ok(file)
    }

    /// Load a watcher, or fall back to a default value (#115 0x57d2200, e.g.
    /// `override_gossip_config.json` from 0x5644c40). Only a regular file
    /// (0x1500d20) is loaded. Otherwise the default is used, written first
    /// when `create` is set, and a failed write panics at the caller. A load
    /// failure keeps the default without writing it. It is reported once,
    /// limited with its prefix, and kept as the last load error. Both fallbacks
    /// start at the epoch with the five-second gate unprimed.
    ///
    /// # Panics
    /// When `create` is set, no regular file exists and `write` fails.
    #[track_caller]
    pub fn load_or_default(
        path: String,
        create: bool,
        default: impl FnOnce() -> T,
        load: impl FnOnce(&str) -> anyhow::Result<T>,
        write: impl FnOnce(&T, &str) -> anyhow::Result<()>,
        report: impl FnOnce(fmt::Arguments<'_>),
    ) -> Self {
        if !crate::daily_liner::is_file(&path) {
            let value = default();
            let _ = crate::build_mode::cached_arguments();
            if create {
                write(&value, &path).unwrap();
            }
            return Self::new(path, value, 5.0).expect("valid config check interval");
        }
        let copy = path.clone();
        Self::load_config(path, load).unwrap_or_else(|error| {
            // file_mod_time_tracker.rs:119:17, template 0x43dc01.
            let message = format_args!("could not load file, using default value. Error: {error}");
            report(format_args!("{}", LimitedDisplay(message)));
            let mut file = Self::new(copy, default(), 5.0).expect("valid config check interval");
            file.error = Some(error);
            file
        })
    }

    pub fn last_error(&self) -> Option<&anyhow::Error> {
        self.error.as_ref()
    }

    /// Report the previous failure while retaining the last usable value.
    pub fn value(&self, report: impl FnOnce(fmt::Arguments<'_>)) -> &T {
        crate::file_value::FileValue::Tracked(self).value(report)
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
                // 0x57d2de2 wraps the complete update, including the path.
                let message = format_args!(
                    "Error updating FileModTimeTracker for {}: {error}",
                    self.path
                );
                report(format_args!("{}", LimitedDisplay(message)));
                self.error = Some(error);
                false
            }
        }
    }
}

impl<'a, T> crate::file_value::FileValue<'a, TrackedFile<T>, T> {
    /// Select a direct value or the last usable file value. Limit the entire
    /// diagnostic, including the prefix, as in the Display call at 0x565c3b8.
    pub fn value(&self, report: impl FnOnce(fmt::Arguments<'_>)) -> &'a T {
        self.resolve(
            |file| (&file.value, file.last_error()),
            |error| {
                let message = format_args!("Last load of FileModTimeTracker failed: {error}");
                report(format_args!("{}", LimitedDisplay(message)));
            },
        )
    }
}

#[cfg(test)]
mod value_tests {
    use super::*;
    use crate::file_value::FileValue;

    #[test]
    fn cached_read_truncates_at_a_character_boundary() {
        let mut file = TrackedFile::new("x".into(), 17, 1.0).unwrap();
        let prefix = "Last load of FileModTimeTracker failed: ";
        let text = "x".repeat(9_999 - prefix.len());
        file.error = Some(anyhow::Error::msg(format!("{text}é")));
        for _ in 0..2 {
            let mut message = String::new();
            let value = file.value(|args| message = args.to_string());
            assert!(std::ptr::eq(value, &file.value));
            assert_eq!(message, format!("{prefix}{text}[...]"));
        }
    }

    #[test]
    fn report_includes_the_prefix_in_the_limit() {
        let mut file = TrackedFile::new("x".into(), 17, 1.0).unwrap();
        file.error = Some(anyhow::Error::msg("x".repeat(10_001)));
        let mut message = String::new();
        let value = FileValue::Tracked(&file).value(|args| message = args.to_string());
        assert!(std::ptr::eq(value, &file.value));
        assert!(message.starts_with("Last load of FileModTimeTracker failed: "));
        assert_eq!(message.len(), 10_005);
        assert!(message.ends_with("[...]"));
        assert!(file.last_error().is_some());
    }
}
