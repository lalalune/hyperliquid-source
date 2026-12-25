use chrono::NaiveDateTime;
use std::sync::atomic::AtomicBool;

pub static FLUSH: AtomicBool = AtomicBool::new(false);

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

    #[inline(never)]
    pub fn due(&mut self, now: NaiveDateTime) -> bool {
        let due = self
            .last
            .map_or(true, |last| (now - last).num_seconds() as f64 > self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }
}

#[inline(never)]
pub fn discard(path: &str) {
    for name in [path, "."] {
        if let Err(e) = std::fs::remove_file(name) {
            let b: Box<dyn std::error::Error> = Box::new(e);
            std::hint::black_box(&b);
        }
        let _ = std::fs::remove_dir(name);
    }
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
