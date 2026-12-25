//! Reload of one watched file, node115-base file_mod_time_tracker.rs.
use crate::{boundary::{is_file, report, Cadence, LogFields}, u::{read_from_file, write_to_file}};
use node115_base::{limited_display::LimitedDisplay, time::{modified_time, utc_now, NaiveDateTime, Sample}};
use serde::{de::DeserializeOwned, Serialize};

pub struct FileModTimeTracker<T> {
    pub path: String,
    pub modified: NaiveDateTime,
    pub value: T,
    pub checks: Cadence,
    pub error: Option<anyhow::Error>,
}

impl<T: DeserializeOwned> FileModTimeTracker<T> {
    #[track_caller]
    pub fn reload_if_changed(&mut self) -> bool {
        if !self.checks.tick(Sample(utc_now())) {
            return false;
        }
        let path = self.path.as_str();
        let result = modified_time(path);
        let Ok(stamp) = result else {
            return false;
        };
        if stamp > self.modified {
            match read_from_file::<T>(path) {
                Ok(value) => {
                    self.value = value;
                    self.modified = stamp;
                    self.error = None;
                    let _ = node115_base::build_mode::cached_arguments();
                    return true;
                }
                Err(error) => {
                    report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                        "Error updating FileModTimeTracker for {}: {error}", self.path))));
                    self.error = Some(error);
                }
            }
        }
        false
    }
}

/// The by-value argument of the constructor: the watched path and whether a missing file is created.
pub struct TrackedPath {
    pub path: String,
    pub create: bool,
}

impl<T: DeserializeOwned + Serialize> FileModTimeTracker<T> {
    /// Load the watched file, or fall back to a default value.
    #[track_caller]
    pub fn load_or_default(file: TrackedPath, default: impl Fn() -> T) -> Self {
        let create = file.create;
        if !is_file(&file.path) {
            let value = default();
            if create {
                let _ = node115_base::build_mode::cached_arguments();
                write_to_file(&value, &file.path).unwrap();
            } else {
                let _ = node115_base::build_mode::cached_arguments();
            }
            return Self { path: file.path, value, checks: Cadence::new(5.0), error: None, modified: NaiveDateTime::default() };
        }
        let copy = file.path.clone();
        // Built before the load and moved into the fallback: this is what puts the interval and gate stores right
        // after the path in the error route of 0x57d1dc0.
        let checks = Cadence::new(5.0);
        macro_rules! fallback {
            () => {
                move |error| {
                    report(LogFields::default(), format_args!("{}", LimitedDisplay(format_args!(
                        "could not load file, using default value. Error: {error}"))));
                    Self { path: copy, value: default(), checks, error: Some(error), modified: NaiveDateTime::default() }
                }
            };
        }
        // Round 6: the loader result as a temporary reproduces 0x57d1dc0 and 0x2c7e4d0; bound to a named local it
        // reproduces 0x57d1dc0 and 0x57d2200 (the local has no lifetime markers, so its 0x90-byte slot is not shared
        // with the default value). No single form reproduces all three yet; see README.md.
        #[cfg(not(feature = "named-result"))]
        return Self::load(file.path).unwrap_or_else(fallback!());
        #[cfg(feature = "named-result")]
        {
            let loaded = Self::load(file.path);
            loaded.unwrap_or_else(fallback!())
        }
    }

    #[track_caller]
    pub fn load(path: String) -> anyhow::Result<Self> {
        let path = path;
        let modified = modified_time(&path)?;
        let value = read_from_file::<T>(&path)?;
        let _ = node115_base::build_mode::cached_arguments();
        Ok(Self { path, value, checks: Cadence::new(5.0), error: None, modified })
    }
}

/// A value kept in a file under the tracker directory, named by its NAME.
pub trait Tracked: DeserializeOwned + Serialize + Default {
    const NAME: &'static str;
}

impl<T: Tracked> FileModTimeTracker<T> {
    #[track_caller]
    pub fn open((path, create): (String, bool)) -> Self {
        Self::load_or_default(TrackedPath { path, create }, T::default)
    }

    #[inline(never)]
    #[track_caller]
    pub fn tracked() -> Self {
        const SUFFIX: &str = "";
        Self::open((format!("{}{}/file_mod_time_tracker/{}.json", crate::static_config::STATIC_CONFIG.cham_dir, SUFFIX, T::NAME), true))
    }
}
