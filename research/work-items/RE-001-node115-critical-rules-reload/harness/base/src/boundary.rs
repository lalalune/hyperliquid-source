//! Callees that the node keeps in other crates. Only their call boundary matters.
use node115_base::time::{NaiveDateTime, Sample};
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

/// Same statements as `Cadence::tick` of src/net-utils/src/ip_semaphore.rs (0x154ce40).
pub struct Cadence { interval: f64, last: Option<Sample> }
impl Cadence {
    #[inline]
    pub fn new(interval: f64) -> Self { Cadence { interval, last: None } }
    #[inline]
    pub fn tick(&mut self, now: NaiveDateTime) -> bool {
        let now = Sample(now);
        let due = match self.last {
            None => true,
            Some(_) => passed(now, self.interval, self.last.unwrap()),
        };
        if due {
            self.last = Some(now);
        }
        due
    }
}
#[inline(always)]
fn passed(now: Sample, interval: f64, previous: Sample) -> bool { previous + interval < now }
