//! Callees that the node keeps in other crates. Only their call boundary matters.
use node115_base::time::NaiveDateTime;
use chrono::TimeDelta;
use std::{fmt, fs, hint::black_box};

#[inline(never)]
pub fn expand(path: &str) -> String {
    black_box(path).to_owned()
}

#[inline(never)]
pub fn is_file(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file())
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct LogFields(Option<&'static str>, u8, u8, u8, u8, u8, u8);

#[inline(never)]
#[track_caller]
pub fn report(fields: LogFields, message: fmt::Arguments<'_>) {
    black_box((fields.0, fields.1, message, std::panic::Location::caller()));
}

pub struct Cadence {
    interval: f64,
    last: Option<NaiveDateTime>,
}

impl Cadence {
    #[inline]
    pub fn new(interval: f64) -> Self {
        Cadence { interval, last: None }
    }

    /// Same statements as `FlushGate::tick` of src/node115-base/src/cadence.rs (0x154ce40), but not marked `inline(never)`:
    /// it stays out of line by its size, and ThinLTO sees what it does with the gate.
    #[cfg_attr(neg_opaque_tick, inline(never))]
    pub fn tick(&mut self, now: &NaiveDateTime) -> bool {
        if let Some(previous) = self.last {
            let duration = node115_base::cadence::duration_from_seconds(self.interval);
            let nanos = duration.as_nanos().min(i64::MAX as u128) as i64;
            let deadline = previous.checked_add_signed(TimeDelta::nanoseconds(nanos));
            if deadline.as_ref().unwrap_or(&NaiveDateTime::MAX) >= now {
                return false;
            }
        }
        self.last = Some(*now);
        true
    }
}
