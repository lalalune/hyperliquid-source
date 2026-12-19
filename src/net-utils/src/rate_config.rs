//! Reload the integer multiplier used at #115 0x59db5fb.
//! The optional floating-point alert at 0x59db525 is independent.

use crate::{ip_semaphore::Cadence, rate_limiter::LimitSource};
use node115_base::limited_display::LimitedDisplay;
use node115_base::time::{NaiveDateTime, Sample, from_unix_millis};
use std::fmt::{self, Debug, Display};

#[cfg(feature = "rate-files")]
pub mod file;

const DEFAULT_MULTIPLIER: u64 = 100;
const CHECK_SECONDS: f64 = 5.0;

/// The empty fields written at 0x57d3370..0x57d3381, before the message. One
/// pointer-sized niche is absent and six single bytes are zero. Their names
/// and meanings are unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct LogFields(
    pub Option<&'static str>,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
    pub u8,
);

/// Boundary of the observed clock, metadata, configuration and logging calls.
/// The caller selects the path and supplies any storage or diagnostics.
pub trait MultiplierStore {
    type Error: Debug + Display;
    fn now(&self) -> NaiveDateTime;
    fn is_file(&self, path: &str) -> bool;
    fn write_default(&self, path: &str, value: u64) -> Result<(), Self::Error>;
    fn modified(&self, path: &str) -> Result<NaiveDateTime, Self::Error>;
    #[track_caller]
    fn load(&self, path: &str) -> Result<u64, Self::Error>;
    #[track_caller]
    fn report(&self, message: fmt::Arguments<'_>);
    /// Fields written before the message is formatted.
    #[inline(always)]
    fn log_fields(&self) -> LogFields {
        LogFields::default()
    }
    /// Report with the structured fields. The default drops them.
    #[track_caller]
    fn report_with(&self, fields: LogFields, message: fmt::Arguments<'_>) {
        let _ = fields;
        self.report(message);
    }
}

/// Per-limiter state at +0x28. With a stateless store and a one-word optional
/// error the constructor at 0x477dea0 writes 80 bytes.
#[derive(Debug)]
#[repr(C)]
pub struct TrackedMultiplier<S: MultiplierStore> {
    path: String,
    factor: u64,
    checks: Cadence,
    error: Option<S::Error>,
    modified: NaiveDateTime,
    store: S,
}

impl<S: MultiplierStore> TrackedMultiplier<S> {
    /// The IP constructor at 0x4784335 enables creation on a missing path.
    /// A failed initial write panics at 0x477df5a. Failed reads use 100.
    #[track_caller]
    pub fn open(path: String, store: S) -> Self {
        let mut source = Self {
            path,
            factor: DEFAULT_MULTIPLIER,
            checks: Cadence::new(CHECK_SECONDS),
            error: None,
            modified: from_unix_millis(0).unwrap(),
            store,
        };
        if !source.store.is_file(&source.path) {
            // 0x477df0f precedes the default write even if that write fails.
            let _ = node115_base::build_mode::cached_arguments();
            source
                .store
                .write_default(&source.path, DEFAULT_MULTIPLIER)
                .unwrap();
            return source;
        }
        let path = source.path.as_str();
        let result = match source.store.modified(path) {
            Ok(stamp) => source.store.load(path).map(|value| (stamp, value)),
            Err(error) => Err(error),
        };
        match result {
            Ok((stamp, value)) => {
                // Success checks the same cell at 0x477e01b.
                let _ = node115_base::build_mode::cached_arguments();
                source.factor = value;
                source.modified = stamp;
            }
            Err(error) => {
                source.store.report_with(
                    source.store.log_fields(),
                    format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "could not load file, using default value. Error: {error}"
                        ))
                    ),
                );
                source.error = Some(error);
            }
        }
        source
    }

    pub fn last_error(&self) -> Option<&S::Error> {
        self.error.as_ref()
    }

    /// At 0x57d32a0 the check advances even on metadata failure. Only a
    /// successful read commits a newer timestamp, so an error is retryable.
    #[track_caller]
    pub fn reload_if_changed(&mut self) -> bool {
        if !self.checks.tick(Sample(self.store.now())) {
            return false;
        }
        // One borrow of the path serves both calls (0x57d32dd, 0x57d3355).
        let path = self.path.as_str();
        // The result outlives the body: its tag is tested again at 0x57d3459.
        let result = self.store.modified(path);
        let stamp = match result {
            Ok(stamp) => stamp,
            Err(error) => {
                // Record and report a metadata failure like a load failure;
                // returning silently left `last_error` showing the previous
                // state (or none) for a config that is actually unreadable.
                // `modified` is left untouched, so the error stays retryable.
                self.store.report_with(
                    self.store.log_fields(),
                    format_args!(
                        "{}",
                        LimitedDisplay(format_args!(
                            "Error updating FileModTimeTracker for {}: {error}",
                            self.path
                        ))
                    ),
                );
                self.error = Some(error);
                return false;
            }
        };
        // A restored or copied config can carry an older mtime than the
        // loaded one; `>` alone then never reloads it. Any different
        // stamp is a different file state worth loading. A recorded
        // error also forces a load: after a metadata failure the file
        // can recover with the exact stamp already loaded, and without
        // this the stale error (and its per-call log) never clears.
        if stamp != self.modified || self.error.is_some() {
            match self.store.load(path) {
                Ok(value) => {
                    self.factor = value;
                    self.modified = stamp;
                    self.error = None;
                    // 0x57d344f checks the argument cache after the old error drops.
                    let _ = node115_base::build_mode::cached_arguments();
                    return true;
                }
                Err(error) => {
                    self.store.report_with(
                        self.store.log_fields(),
                        format_args!(
                            "{}",
                            LimitedDisplay(format_args!(
                                "Error updating FileModTimeTracker for {}: {error}",
                                self.path
                            ))
                        ),
                    );
                    self.error = Some(error);
                }
            }
        }
        false
    }
}

impl<S: MultiplierStore> LimitSource for TrackedMultiplier<S> {
    fn multiplier(&self) -> u64 {
        if let Some(error) = &self.error {
            self.store.report_with(
                self.store.log_fields(),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!(
                        "Last load of FileModTimeTracker failed: {error}"
                    ))
                ),
            );
        }
        self.factor
    }

    fn refresh(&mut self) {
        self.reload_if_changed();
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Debug)]
    struct Fake {
        now_ms: Cell<u64>,
        stamp_ms: Cell<u64>,
        value: Cell<u64>,
        fail_modified: Cell<bool>,
    }

    impl MultiplierStore for Fake {
        type Error = String;
        fn now(&self) -> NaiveDateTime {
            from_unix_millis(self.now_ms.get()).unwrap()
        }
        fn is_file(&self, _path: &str) -> bool {
            true
        }
        fn write_default(&self, _path: &str, _value: u64) -> Result<(), String> {
            Ok(())
        }
        fn modified(&self, _path: &str) -> Result<NaiveDateTime, String> {
            if self.fail_modified.get() {
                return Err("gone".to_owned());
            }
            Ok(from_unix_millis(self.stamp_ms.get()).unwrap())
        }
        fn load(&self, _path: &str) -> Result<u64, String> {
            Ok(self.value.get())
        }
        fn report(&self, _message: fmt::Arguments<'_>) {}
    }

    #[test]
    fn a_config_restored_with_an_older_mtime_still_reloads() {
        let store = Fake {
            now_ms: Cell::new(0),
                stamp_ms: Cell::new(10_000),
                value: Cell::new(7),
                fail_modified: Cell::new(false),
            };
        let mut tracked = TrackedMultiplier::open("config.json".into(), store);
        assert_eq!(tracked.factor, 7);
        // The file is replaced by a copy whose mtime is older.
        tracked.store.stamp_ms.set(5_000);
        tracked.store.value.set(9);
        assert!(tracked.reload_if_changed());
        assert_eq!(tracked.factor, 9);
        // An unchanged stamp does not reload again.
        tracked.store.now_ms.set(60_000);
        tracked.store.value.set(11);
        assert!(!tracked.reload_if_changed());
        assert_eq!(tracked.factor, 9);
    }

    #[test]
    fn a_metadata_failure_is_recorded_and_stays_retryable() {
        let store = Fake {
            now_ms: Cell::new(0),
            stamp_ms: Cell::new(10_000),
            value: Cell::new(7),
            fail_modified: Cell::new(false),
        };
        let mut tracked = TrackedMultiplier::open("config.json".into(), store);
        assert_eq!(tracked.factor, 7);
        assert_eq!(tracked.last_error(), None);
        tracked.store.now_ms.set(10_000);
        tracked.store.fail_modified.set(true);
        assert!(!tracked.reload_if_changed());
        assert_eq!(tracked.factor, 7);
        assert_eq!(tracked.last_error().map(String::as_str), Some("gone"));
        // The stamp was not committed, so recovery reloads the new value.
        tracked.store.now_ms.set(20_000);
        tracked.store.fail_modified.set(false);
        tracked.store.stamp_ms.set(15_000);
        tracked.store.value.set(9);
        assert!(tracked.reload_if_changed());
        assert_eq!(tracked.factor, 9);
        assert_eq!(tracked.last_error(), None);
    }

    #[test]
    fn recovery_with_the_same_stamp_clears_a_metadata_error() {
        let store = Fake {
            now_ms: Cell::new(0),
            stamp_ms: Cell::new(10_000),
            value: Cell::new(7),
            fail_modified: Cell::new(false),
        };
        let mut tracked = TrackedMultiplier::open("config.json".into(), store);
        tracked.store.now_ms.set(10_000);
        tracked.store.fail_modified.set(true);
        assert!(!tracked.reload_if_changed());
        assert_eq!(tracked.last_error().map(String::as_str), Some("gone"));
        // The file is readable again with the stamp already loaded:
        // the stale error must clear instead of logging forever.
        tracked.store.now_ms.set(20_000);
        tracked.store.fail_modified.set(false);
        assert!(tracked.reload_if_changed());
        assert_eq!(tracked.factor, 7);
        assert_eq!(tracked.last_error(), None);
        // And an unchanged, error-free stamp still does not reload.
        tracked.store.now_ms.set(30_000);
        tracked.store.value.set(11);
        assert!(!tracked.reload_if_changed());
        assert_eq!(tracked.factor, 7);
    }
}
