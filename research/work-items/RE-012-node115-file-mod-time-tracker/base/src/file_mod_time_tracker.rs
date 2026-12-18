//! Reload of one watched file, node115-base file_mod_time_tracker.rs.
use crate::{boundary::{report, Cadence, LogFields}, u::read_from_file};
use node115_base::{limited_display::LimitedDisplay, time::{modified_time, utc_now, NaiveDateTime, Sample}};
use serde::de::DeserializeOwned;

pub struct FileModTimeTracker<T> {
    pub path: String,
    pub value: T,
    pub checks: Cadence,
    pub error: Option<anyhow::Error>,
    pub modified: NaiveDateTime,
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

