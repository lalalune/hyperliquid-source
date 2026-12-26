use crate::opaque;
use chrono::NaiveDateTime;
use std::{panic::Location, sync::atomic::AtomicBool};

pub static FLUSH: AtomicBool = AtomicBool::new(false);

/// The flush cadence.
pub struct Gate {
    interval: f64,
    last: Option<NaiveDateTime>,
}

impl Gate {
    pub fn new() -> Self {
        Self {
            interval: 1.0,
            last: None,
        }
    }

    /// Stand-in for 0x154ce40.
    #[inline(never)]
    pub fn due(&mut self, now: &NaiveDateTime) -> bool {
        let now = *now;
        let due = self
            .last
            .map_or(true, |last| (now - last).num_seconds() as f64 > self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }
}

/// 0x260 bytes. The content is not claimed.
pub struct Histogram(pub [u64; 0x260 / 8]);

impl Histogram {
    /// Stand-in for 0x1547530.
    #[inline(never)]
    #[track_caller]
    pub fn observe(&mut self, value: f64, count: usize) {
        let text = format!("{value}{count}{}", Location::caller());
        self.0[0] += text.len() as u64;
        unsafe { opaque(text.as_ptr()) }
    }
}

/// A second unit that drops an I/O error keeps its drop glue shared.
#[inline(never)]
pub fn discard(path: &str) {
    for name in [path, "."] {
        let _ = std::fs::remove_file(name);
        let _ = std::fs::remove_dir(name);
    }
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
