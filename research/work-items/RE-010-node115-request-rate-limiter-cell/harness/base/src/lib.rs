//! Layout model of the base observer (constructor 0x1548bb0, 0x260 bytes).
//! Field order and offsets follow the shared observer record body; only the
//! fields the request rate limiter cell writes are public.
use std::collections::VecDeque;

#[derive(Default)]
pub struct Totals {
    pub count: u64,
    pub calls: u64,
    pub sum: f64,
}

/// 12-byte, 4-aligned stand-in for a calendar timestamp.
#[derive(Clone, Copy)]
pub struct Stamp(pub [i32; 3]);

/// 0xb0-byte stand-in for an optional report stream.
pub struct Liner {
    pub directory: String,
    pub rest: [u64; 19],
}

#[repr(C)]
pub struct Observer {
    /// +0x0 / +0x8
    pub secondary: Option<f64>,
    /// +0x10..+0x28
    pub last_window: Option<(u64, u64)>,
    pub name: String,
    recent: VecDeque<f64>,
    pending: Vec<f64>,
    /// +0x78
    window: Totals,
    maximum: f64,
    daily_stream: Option<Liner>,
    interval_stream: Option<Liner>,
    /// +0x1f8: ring and vector capacity (2000 by default).
    pub capacity: usize,
    day: Totals,
    primary_input: f64,
    interval_seconds: f64,
    interval_start: Stamp,
    limit: usize,
    date: i32,
    day_start: Stamp,
    last_report: Stamp,
    scaled: bool,
    mode: bool,
}

impl Observer {
    #[inline(never)]
    pub fn new(mode: bool, name: &str, primary_input: f64) -> Self {
        let now = Stamp([name.len() as i32, 0, 0]);
        Observer {
            secondary: None,
            last_window: None,
            name: name.to_owned(),
            recent: VecDeque::new(),
            pending: Vec::new(),
            window: Totals::default(),
            maximum: 0.0,
            daily_stream: None,
            interval_stream: None,
            capacity: 2000,
            day: Totals::default(),
            primary_input,
            interval_seconds: 30.0,
            interval_start: now,
            limit: 1000,
            date: 0,
            day_start: now,
            last_report: now,
            scaled: false,
            mode,
        }
    }

    /// Not a MIR leaf (the assertion's panic call), so rustc does not offer it for
    /// cross-crate MIR inlining; thin LTO imports and inlines it, and the check folds
    /// on the constant argument. This keeps the observer temporary borrowed, which is
    /// what leaves the second 0x1f8-byte copy hop node #115 has at 0x2f195e1.
    pub fn set_secondary(&mut self, secondary: f64) {
        assert!(secondary > 0.0);
        self.secondary = Some(secondary);
    }

    pub fn rest(&self) -> u64 {
        self.name.len() as u64 + self.capacity as u64 + self.limit as u64 + self.recent.len() as u64
            + self.pending.len() as u64 + self.window.count + self.day.calls
            + self.daily_stream.is_some() as u64 + self.interval_stream.is_some() as u64
            + (self.maximum + self.primary_input + self.interval_seconds) as u64
            + (self.interval_start.0[0] + self.day_start.0[1] + self.last_report.0[2] + self.date) as u64
            + self.scaled as u64 + self.mode as u64
    }
}

const _: () = assert!(std::mem::size_of::<Observer>() == 0x260);
const _: () = assert!(std::mem::offset_of!(Observer, capacity) == 0x1f8);
const _: () = assert!(std::mem::offset_of!(Observer, last_window) == 0x10);
const _: () = assert!(std::mem::offset_of!(Observer, window) == 0x78);
const _: () = assert!(std::mem::offset_of!(Observer, scaled) == 0x25c);
