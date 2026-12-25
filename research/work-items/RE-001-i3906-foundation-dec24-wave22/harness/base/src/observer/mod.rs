//! Constructor of the 608-byte latency observer (#115 0x1548bb0).
//! Names are descriptive. Fields are in recovered declaration order: the
//! constructor stores them in this order and rustc's layout of it gives the
//! #115 offsets asserted below.
use chrono::{NaiveDate, NaiveDateTime, Utc};
use std::{collections::VecDeque, mem::offset_of, num::NonZeroUsize};

pub mod liner;
pub mod scale;
use liner::DailyLiner;

#[derive(Default)]
struct Totals {
    _count: u64,
    _calls: u64,
    _sum: f64,
}

#[derive(Default)]
struct Window {
    _pending: Vec<f64>,
    _count: u64,
    _calls: u64,
    _sum: f64,
    _max: f64,
}

/// Interval with the time it last fired; starts unset.
struct Every {
    _seconds: f64,
    last: Option<NaiveDateTime>,
}

impl Every {
    fn new(seconds: f64) -> Self {
        Self { _seconds: seconds, last: None }
    }

    fn reset(&mut self, now: NaiveDateTime) {
        self.last = Some(now);
    }
}

fn utc_now() -> NaiveDateTime {
    Utc::now().naive_utc()
}

fn utc_today() -> NaiveDate {
    Utc::now().naive_local().date()
}

fn finite_non_negative(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 { value } else { 0.0 }
}

pub struct Observer {
    name: String,
    date: NaiveDate,
    day: Totals,
    capacity: NonZeroUsize,
    recent: VecDeque<f64>,
    window: Window,
    daily: Option<DailyLiner>,
    hourly: Option<DailyLiner>,
    primary: f64,
    mode: u8,
    report: Every,
    sampled: bool,
    pub secondary: Option<f64>,
    day_start: NaiveDateTime,
    limit: usize,
    last_report: NaiveDateTime,
    last_window: Option<(u64, u64)>,
}

const _: () = {
    assert!(size_of::<Observer>() == 0x260);
    assert!(offset_of!(Observer, secondary) == 0 && offset_of!(Observer, last_window) == 0x10);
    assert!(offset_of!(Observer, name) == 0x28 && offset_of!(Observer, recent) == 0x40);
    assert!(offset_of!(Observer, window) == 0x60 && offset_of!(Observer, daily) == 0x98);
    assert!(offset_of!(Observer, hourly) == 0x148 && offset_of!(Observer, capacity) == 0x1f8);
    assert!(offset_of!(Observer, day) == 0x200 && offset_of!(Observer, primary) == 0x218);
    assert!(offset_of!(Observer, report) == 0x220 && offset_of!(Observer, limit) == 0x238);
    assert!(offset_of!(Observer, date) == 0x240 && offset_of!(Observer, day_start) == 0x244);
    assert!(offset_of!(Observer, last_report) == 0x250 && offset_of!(Observer, sampled) == 0x25c);
    assert!(offset_of!(Observer, mode) == 0x25d);
};

impl Observer {
    #[inline(never)]
    pub fn new(mode: u8, primary: f64, name: &str) -> Self {
        let now = utc_now();
        let daily = None;
        let hourly = None;
        let mut report = Every::new(30.0);
        report.reset(now);
        Self {
            name: name.to_owned(),
            date: utc_today(),
            day: Totals::default(),
            capacity: NonZeroUsize::new(2000).unwrap(),
            recent: VecDeque::new(),
            window: Window::default(),
            daily,
            hourly,
            primary: finite_non_negative(primary * scale::factor()),
            mode,
            report,
            sampled: false,
            secondary: None,
            day_start: now,
            limit: 1000,
            last_report: now,
            last_window: None,
        }
    }

    /// Stands for the record at 0x1547530.
    #[inline(never)]
    #[track_caller]
    pub fn record(&mut self, value: f64, count: u64) {
        std::hint::black_box((&mut *self, value, count, std::panic::Location::caller()));
        if std::hint::black_box(false) { panic!() }
    }

    pub fn with_secondary(self, threshold: f64) -> Self { Self { secondary: Some(threshold), ..self } }
    pub fn set_secondary(&mut self, threshold: Option<f64>) { self.secondary = threshold; }
    pub fn to_owned_self(self) -> Self { self }
    pub fn secondary(mut self, threshold: f64) -> Self {
        self.secondary = Some(threshold);
        self
    }
}
