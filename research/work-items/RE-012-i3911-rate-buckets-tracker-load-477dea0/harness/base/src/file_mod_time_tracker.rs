#![forbid(unsafe_code)]
//! Clean-room FileModTimeTracker<T>::load_or_default for node #115 `0x477dea0` (`1,016 B`).
use crate::{
    boundary::{is_file, report, Cadence, LogFields},
    u::{read_from_file, write_to_file},
};
use node115_base::{
    limited_display::LimitedDisplay,
    time::{modified_time, NaiveDateTime},
};
use serde::{de::DeserializeOwned, Serialize};

pub struct FileModTimeTracker<T> {
    pub path: String,
    pub modified: NaiveDateTime,
    pub value: T,
    pub checks: Cadence,
    pub error: Option<anyhow::Error>,
}

/// By-value constructor input: watched path + whether to create missing files.
pub struct TrackedPath {
    pub path: String,
    pub create: bool,
}

impl<T: DeserializeOwned + Serialize> FileModTimeTracker<T> {
    /// Load watched file or fall back to default (creating when `file.create` is true).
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
            return Self {
                path: file.path,
                value,
                checks: Cadence::new(5.0),
                error: None,
                modified: NaiveDateTime::default(),
            };
        }
        let copy = file.path.clone();
        let checks = Cadence::new(5.0);
        Self::load(file.path).unwrap_or_else(move |error| {
            report(
                LogFields::default(),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!(
                        "could not load file, using default value. Error: {error}"
                    ))
                ),
            );
            Self {
                path: copy,
                value: default(),
                checks,
                error: Some(error),
                modified: NaiveDateTime::default(),
            }
        })
    }

    #[track_caller]
    pub fn load(path: String) -> anyhow::Result<Self> {
        let modified = modified_time(&path)?;
        let value = read_from_file::<T>(&path)?;
        let _ = node115_base::build_mode::cached_arguments();
        Ok(Self {
            path,
            value,
            checks: Cadence::new(5.0),
            error: None,
            modified,
        })
    }
}
