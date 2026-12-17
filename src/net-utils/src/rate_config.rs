//! Reload the integer multiplier used at #115 0x59db5fb.
//! The optional floating-point alert at 0x59db525 is independent.

use crate::{ip_semaphore::Cadence, rate_limiter::LimitSource};
use node115_base::limited_display::LimitedDisplay;
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::fmt::{self, Debug, Display};

#[cfg(feature = "rate-files")]
pub mod file;

const DEFAULT_MULTIPLIER: u64 = 100;
const CHECK_SECONDS: f64 = 5.0;

/// Parameters passed by the three tracker warnings to #115 0x150b310.
/// Only the absent context and all-clear flags have been established here.
#[repr(C)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReportOptions {
    pub context: Option<&'static str>,
    // Named by byte offset in the record read at 0x150b358..0x150b383.
    pub flag_10: bool,
    pub flag_11: bool,
    pub flag_12: bool,
    pub flag_13: bool,
    pub flag_14: bool,
    pub flag_15: bool,
}

/// Boundary of the observed clock, metadata, configuration and logging calls.
/// The caller selects the path and supplies any storage or diagnostics.
pub trait MultiplierStore {
    type Error: Debug + Display;
    fn now(&self) -> NaiveDateTime;
    fn is_file(&self, path: &str) -> bool;
    #[track_caller]
    fn write_default(&self, path: &str, value: u64) -> Result<(), Self::Error>;
    fn modified(&self, path: &str) -> Result<NaiveDateTime, Self::Error>;
    #[track_caller]
    fn load(&self, path: &str) -> Result<u64, Self::Error>;
    #[track_caller]
    fn report(&self, message: fmt::Arguments<'_>);

    /// A sink that accepts the node's diagnostic options can override this.
    #[track_caller]
    fn report_with(&self, _options: ReportOptions, message: fmt::Arguments<'_>) {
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
                    ReportOptions::default(),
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
        if !self.checks.tick(&self.store.now()) {
            return false;
        }
        let path = self.path.as_str();
        // Keep the metadata result alive through load and cache initialization
        // (cleanup at 0x57d34d4). Both operations borrow the same path.
        let metadata = self.store.modified(path);
        let Ok(stamp) = metadata else {
            return false;
        };
        if stamp > self.modified {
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
                        ReportOptions::default(),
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
                ReportOptions::default(),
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
