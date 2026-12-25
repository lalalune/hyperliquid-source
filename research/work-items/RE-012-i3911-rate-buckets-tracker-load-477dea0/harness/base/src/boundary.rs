#![forbid(unsafe_code)]
//! Out-of-line boundary callees kept in other crates in node #115.
use node115_base::time::Sample;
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
    last: Option<Sample>,
}

impl Cadence {
    #[inline]
    pub fn new(interval: f64) -> Self {
        Cadence {
            interval,
            last: None,
        }
    }

    #[inline(never)]
    pub fn tick(&mut self, now: Sample) -> bool {
        let due = self.last.is_none_or(|last| last + self.interval < now);
        if due {
            self.last = Some(now);
        }
        due
    }
}
