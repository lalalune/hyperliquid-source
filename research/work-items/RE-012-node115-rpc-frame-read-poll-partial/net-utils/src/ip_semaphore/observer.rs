use chrono::{NaiveDate, NaiveDateTime};
use node115_base::{bucket_guard::observer::Totals, daily_liner::DailyLiner, time::utc_now};
use std::collections::VecDeque;

// 0x1548bb0, 0x1547530 and 0x4770650. IP admission, read/write locks and LZ4 timing.
// No record or output operation is reached by the per-IP acquisition.
#[repr(C)]
pub struct Observer {
    pub secondary: Option<f64>,
    pub last_window: Option<(u64, u64)>,
    pub name: String,
    recent: VecDeque<f64>,
    pending: Vec<f64>,
    window: Totals,
    maximum: f64,
    daily_stream: Option<DailyLiner>,
    interval_stream: Option<DailyLiner>,
    capacity: usize,
    pub day: Totals,
    pub primary_input: f64,
    interval_seconds: f64,
    interval_start: NaiveDateTime,
    limit: usize,
    date: NaiveDate,
    day_start: NaiveDateTime,
    last_report: NaiveDateTime,
    scaled: bool,
    mode: bool,
}

impl Observer {
    // Preserve the input to 0x1548cc2. No node configuration is loaded here.
    // The timing snapshot applies the configuration factor on inspection.
    #[inline(never)]
    pub fn new(mode: bool, name: &str, primary_input: f64) -> Self {
        Self::with_clock(mode, name, primary_input, utc_now)
    }

    fn with_clock(
        mode: bool,
        name: &str,
        primary_input: f64,
        mut clock: impl FnMut() -> NaiveDateTime,
    ) -> Self {
        let now = clock();
        let name = name.to_owned();
        let date = clock().date();
        Self {
            secondary: None,
            last_window: None,
            name,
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
            date,
            day_start: now,
            last_report: now,
            scaled: false,
            mode,
        }
    }

    #[inline]
    pub fn with_secondary(mut self, secondary: f64) -> Self {
        self.secondary = Some(secondary);
        self
    }

    #[inline]
    pub fn with_sampling(mut self) -> Self {
        self.scaled = true;
        self
    }

    #[cfg(feature = "profiled-lock")]
    #[inline]
    pub fn without_sampling(mut self) -> Self {
        self.scaled = false;
        self
    }

    // 0x47712f4 installs the threshold before the sampling flag.
    #[cfg(any(
        feature = "tokio-permits",
        feature = "profiled-lock",
        not(feature = "tcp-reports")
    ))]
    #[inline]
    pub fn sampled(self, secondary: f64) -> Self {
        self.with_secondary(secondary).with_sampling()
    }
}

#[cfg(feature = "tcp-reports")]
impl Observer {
    // Only the in-memory effects are observed with both streams absent.
    // The Location at 0x64976d0 is passed even when no output is open.
    #[track_caller]
    #[inline(never)]
    pub fn record(&mut self, count: u64, seconds: f64) {
        self.record_with(count, seconds, utc_now)
    }

    fn record_with(&mut self, count: u64, seconds: f64, clock: impl FnOnce() -> NaiveDateTime) {
        if count == 0 {
            return;
        }
        let now = clock();
        if self.date != now.date() {
            self.date = now.date();
            self.day_start = now;
            self.day = Totals::default();
            self.recent.clear();
        }
        let count = if self.scaled {
            count.saturating_mul(50)
        } else {
            count
        };
        let product = seconds * count as f64;
        let product = if product.is_finite() && product >= 0.0 {
            product
        } else {
            0.0
        };
        for totals in [&mut self.day, &mut self.window] {
            totals.count = totals.count.saturating_add(count);
            totals.calls = totals.calls.saturating_add(1);
            totals.sum += product;
            if totals.sum.is_infinite() {
                totals.sum = u64::MAX as f64;
            }
        }
        // The ring retains the newest 2000 raw samples. The interval
        // vector retains the first 2000, even when a later value is larger.
        self.recent.push_front(seconds);
        self.recent.truncate(self.capacity);
        if self.pending.len() < self.capacity {
            self.pending.push(seconds);
        }
        self.maximum = if self.maximum > seconds {
            self.maximum
        } else {
            seconds
        };
        if now
            > node115_base::bucket_guard::observer::deadline(
                &self.interval_start,
                self.interval_seconds,
            )
        {
            // The triggering call is part of the old window. With neither
            // output stream configured only its count pair survives.
            self.interval_start = now;
            self.pending = Vec::new();
            let total = std::mem::take(&mut self.window);
            self.maximum = 0.0;
            self.last_window = Some((total.count, total.calls));
            self.last_report = now;
        }
    }
}

#[cfg(all(test, feature = "profiled-lock"))]
impl Observer {
    pub(crate) fn is_sampled_lock(&self) -> bool {
        self.scaled && !self.mode
    }
}

#[cfg(all(test, feature = "tokio-permits"))]
impl Observer {
    pub(super) fn check_initial(&self, name: &str, secondary: f64) {
        assert_eq!(self.name, name);
        assert_eq!(self.primary_input, 1.0);
        assert_eq!(self.secondary, Some(secondary));
        assert!(!self.mode && self.scaled);
        assert_eq!(self.capacity, 2000);
        assert_eq!(self.interval_seconds, 30.0);
        assert_eq!(self.limit, 1000);
        assert!(self.last_window.is_none());
        assert!(self.interval_stream.is_none() && self.daily_stream.is_none());
        assert!(self.recent.is_empty() && self.pending.is_empty());
        assert_eq!(self.maximum, 0.0);
        assert_eq!(self.window, Totals::default());
        assert_eq!(self.day, Totals::default());
    }
}

#[cfg(test)]
#[test]
fn elapsed_anchor_precedes_the_date_read_even_at_midnight() {
    let midnight = NaiveDate::from_ymd_opt(2026, 1, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let before = midnight - chrono::TimeDelta::nanoseconds(1);
    let mut readings = [before, midnight].into_iter();
    let initial = Observer::with_clock(false, "", 1.0, || readings.next().unwrap());
    assert_eq!(readings.next(), None);
    assert_eq!(initial.date, midnight.date());
    assert_eq!(initial.interval_start, before);
    assert_eq!(initial.day_start, before);
    assert_eq!(initial.last_report, before);
    assert_eq!(initial.secondary, None);
    assert!(!initial.scaled);
}

#[cfg(test)]
#[test]
fn observer_configuration_and_owned_fields_match_115() {
    use std::mem::offset_of;
    assert_eq!(size_of::<Observer>(), 0x260);
    assert_eq!(offset_of!(Observer, secondary), 0);
    assert_eq!(offset_of!(Observer, last_window), 0x10);
    assert_eq!(offset_of!(Observer, name), 0x28);
    assert_eq!(offset_of!(Observer, recent), 0x40);
    assert_eq!(offset_of!(Observer, pending), 0x60);
    assert_eq!(offset_of!(Observer, window), 0x78);
    assert_eq!(offset_of!(Observer, maximum), 0x90);
    assert_eq!(offset_of!(Observer, daily_stream), 0x98);
    assert_eq!(offset_of!(Observer, interval_stream), 0x148);
    assert_eq!(offset_of!(Observer, capacity), 0x1f8);
    assert_eq!(offset_of!(Observer, day), 0x200);
    assert_eq!(offset_of!(Observer, primary_input), 0x218);
    assert_eq!(offset_of!(Observer, interval_seconds), 0x220);
    assert_eq!(offset_of!(Observer, interval_start), 0x228);
    assert_eq!(offset_of!(Observer, limit), 0x238);
    assert_eq!(offset_of!(Observer, date), 0x240);
    assert_eq!(offset_of!(Observer, day_start), 0x244);
    assert_eq!(offset_of!(Observer, last_report), 0x250);
    assert_eq!(offset_of!(Observer, scaled), 0x25c);
    assert_eq!(offset_of!(Observer, mode), 0x25d);
}

#[cfg(all(test, feature = "tcp-reports"))]
#[test]
fn sampled_timing_keeps_daily_and_window_history_across_their_own_boundaries() {
    use chrono::TimeDelta;
    use node115_base::bucket_guard::observer::ObserverStats;
    let start = NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_opt(23, 59, 45)
        .unwrap();
    let mut clocks = 0;
    let mut observer = Observer::with_clock(true, "tcp_lz4/in_4002", 0.05, || {
        clocks += 1;
        start
    })
    .with_sampling()
    .with_secondary(0.5);
    assert_eq!(clocks, 2);
    assert!(observer.mode && observer.scaled);
    assert!(observer.daily_stream.is_none() && observer.interval_stream.is_none());
    observer.record_with(0, 1.0, || panic!("zero count read the clock"));
    let mut stats = ObserverStats::new(start, start.date(), true);
    let mut previous = None;
    let deadline = start + TimeDelta::seconds(30);
    for (time, value) in [
        (start, 0.5),
        (deadline, 0.25),
        (deadline + TimeDelta::nanoseconds(1), 0.0),
        (deadline + TimeDelta::days(1), 0.125),
    ] {
        observer.record_with(1, value, || time);
        if let Some(report) = stats.record(1, value, || time) {
            previous = Some((report.window.count, report.window.calls));
        }
        assert_eq!(observer.day, stats.day_totals());
        assert_eq!(observer.last_window, previous);
        if time == deadline {
            assert_eq!(
                observer.day,
                Totals {
                    count: 50,
                    calls: 1,
                    sum: 12.5
                }
            );
            assert_eq!(observer.pending, [0.5, 0.25]);
            assert_eq!(observer.last_window, None);
            assert_eq!(observer.last_report, start);
        } else if time == deadline + TimeDelta::nanoseconds(1) {
            assert_eq!(observer.last_window, Some((150, 3)));
            assert_eq!(observer.last_report, time);
        }
    }
    assert_eq!(observer.last_window, Some((50, 1)));
    assert_eq!(
        observer.day,
        Totals {
            count: 50,
            calls: 1,
            sum: 6.25
        }
    );
    assert!(observer.pending.is_empty());
    assert_eq!(observer.recent.len(), 1);
    assert_eq!(observer.window, Totals::default());
}

#[cfg(all(test, feature = "tcp-reports"))]
#[test]
fn ring_and_window_keep_opposite_ends_and_clamp_bad_products() {
    use node115_base::bucket_guard::observer::ObserverStats;
    let now = NaiveDate::from_ymd_opt(2026, 4, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let mut o = Observer::with_clock(true, "tcp_lz4/out_1", 0.001, || now)
        .with_sampling()
        .with_secondary(0.5);
    let mut stats = ObserverStats::new(now, now.date(), true);
    for value in (0..=2000).map(f64::from) {
        o.record_with(1, value, || now);
        stats.record(1, value, || now);
    }
    assert_eq!((o.recent.len(), o.pending.len()), (2000, 2000));
    assert_eq!((o.recent[0], o.recent[1999]), (2000.0, 1.0));
    assert_eq!((o.pending[0], o.pending[1999]), (0.0, 1999.0));
    assert_eq!(o.maximum, 2000.0);
    for (count, value) in [
        (1, -1.0),
        (u64::MAX, f64::MAX),
        (1, f64::INFINITY),
        (1, f64::NAN),
    ] {
        o.record_with(count, value, || now);
        stats.record(count, value, || now);
        assert_eq!(o.day, stats.day_totals());
        assert_eq!(o.window, o.day);
    }
    assert!(o.maximum.is_nan());
    assert_eq!(o.day.count, u64::MAX);
}
