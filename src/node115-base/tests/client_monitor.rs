//! Node #115 0x1565f40. Keep read counts observable and use no real clocks or files.
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use node115_base::client_monitor::{ClientMonitor, POLL_INTERVAL, Restart};
use node115_base::production::{ClientRestart, Watched, WatchedPath};
use std::time::Duration;

fn utc(day: u32, hour: u32, minute: u32, second: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2024, 2, day)
        .unwrap()
        .and_hms_opt(hour, minute, second)
        .unwrap()
}

fn samples<const N: usize>(times: [NaiveDateTime; N]) -> impl FnMut() -> NaiveDateTime {
    let mut times = times.into_iter();
    move || times.next().expect("unexpected clock read")
}

fn no_file(_: &str) -> Result<f64, ()> {
    panic!("unexpected file age read")
}

const STALE: Restart = Restart::Age(ClientRestart::Stale);
const ERROR: Restart = Restart::Age(ClientRestart::AgeError);

#[test]
fn delay_expiry_precedes_minute_zero_and_is_strict() {
    let start = utc(28, 23, 59, 59);
    let state = ClientMonitor::start(|| start);
    let limit = utc(29, 0, 0, 0) + TimeDelta::milliseconds(100);
    for d in [-1, 0, 1] {
        let sample = limit + TimeDelta::nanoseconds(d);
        let mut clock = [sample, sample].into_iter();
        let result = state.poll(|| clock.next().unwrap(), no_file);
        assert_eq!(clock.len(), 0);
        assert_eq!(result, (d > 0).then_some(Restart::DelayElapsed));
    }
    assert_eq!(Restart::DelayElapsed.code(), 3);
    assert_eq!(POLL_INTERVAL, Duration::from_secs(10));
}

#[test]
fn next_midnight_is_selected_independently_of_start() {
    let before = utc(28, 23, 59, 59);
    let after = utc(29, 0, 0, 0);
    // Date selection before midnight and subtraction after it clamp to zero.
    let crossed = ClientMonitor::start(samples([before, before, after + TimeDelta::seconds(1)]));
    assert_eq!(crossed.poll(|| after, no_file), Some(Restart::DelayElapsed));
    // If the date read itself rolls over, the following midnight is used.
    let later = ClientMonitor::start(samples([before, after, after]));
    assert_eq!(later.poll(|| after, no_file), None);
}

#[test]
fn independent_hour_and_elapsed_reads() {
    let start = utc(28, 1, 0, 0);
    let state = ClientMonitor::start(|| start);
    let grace = utc(28, 1, 30, 0);
    let early = grace - TimeDelta::nanoseconds(1);
    assert_eq!(state.poll(samples([grace, start]), no_file), None);
    assert_eq!(state.poll(samples([grace, grace, early]), no_file), None);
    assert_eq!(
        state.poll(
            samples([grace, grace, start - TimeDelta::hours(2)]),
            no_file
        ),
        None
    );
    let mut hits = 0;
    assert_eq!(
        state.poll(samples([early, grace, grace]), |path| {
            assert_eq!(path, "/tmp/zip_and_upload_ren");
            hits += 1;
            Ok::<_, ()>(1800.0_f64.next_up())
        }),
        Some(STALE)
    );
    assert_eq!(hits, 1);
    assert_eq!(STALE.code(), 1);
    assert_eq!(state.poll(|| grace, |_| Err(())), Some(ERROR));
    assert_eq!(ERROR.code(), 2);
}

fn check_grace(state: &ClientMonitor, start: NaiveDateTime, seconds: i64) {
    let limit = start + TimeDelta::seconds(seconds);
    let just_before = limit - TimeDelta::nanoseconds(1);
    assert_eq!(state.poll(|| just_before, no_file), None);
    assert_eq!(state.poll(|| limit, |_| Err(())), Some(ERROR));
}

#[test]
fn only_age_restarts_advance_the_same_day_count() {
    let t = utc(28, 1, 2, 0);
    let mut state = ClientMonitor::start(|| t);
    check_grace(&state, t, 1800);
    for (reason, seconds) in [
        (STALE, 3600),
        (Restart::DelayElapsed, 3600),
        (ERROR, 5400),
        (ERROR, 5400),
    ] {
        state.restarted(reason, || t);
        check_grace(&state, t, seconds);
    }
    let next = utc(29, 1, 2, 0);
    state.restarted(ERROR, || next);
    check_grace(&state, next, 3600);
    state.restarted(Restart::DelayElapsed, || t);
    check_grace(&state, t, 1800);
}

#[test]
fn delay_uses_the_cap_on_large_clock_rollbacks() {
    let start = utc(28, 12, 2, 0);
    let m = ClientMonitor::start(samples([start, start, start - TimeDelta::days(15)]));
    let limit = start + TimeDelta::seconds(1_000_000);
    assert_eq!(m.poll(samples([limit, utc(28, 12, 0, 0)]), no_file), None);
    assert_eq!(
        m.poll(|| limit + TimeDelta::nanoseconds(1), no_file),
        Some(Restart::DelayElapsed)
    );
}

fn file(base: f64) -> Watched {
    Watched {
        path: WatchedPath::File("file".into()),
        max_age_secs: base,
    }
}

#[test]
fn hook_uses_the_second_read_and_elapsed_is_per_watch() {
    let start = utc(28, 1, 0, 0);
    let mut state = ClientMonitor::start(|| start);
    let hour = utc(28, 13, 1, 0);
    let mut clock = [
        start,
        hour,
        start,
        start + TimeDelta::seconds(1),
        start + TimeDelta::seconds(2),
        hour,
        hour,
        hour,
    ]
    .into_iter();
    let mut paths = Vec::new();
    let mut reason = None;
    state.poll_watches(
        false,
        || clock.next().unwrap(),
        |date, h| {
            assert_eq!((date, h), (hour.date(), 13));
            vec![
                file(1.0),
                file(1.0),
                Watched {
                    path: WatchedPath::Tree("tree".into()),
                    max_age_secs: 2.0,
                },
                file(0.0),
            ]
        },
        |path| {
            paths.push(path.clone());
            Ok::<_, ()>(match path {
                WatchedPath::File(_) => 1.0,
                WatchedPath::Tree(_) => 2.0_f64.next_up(),
            })
        },
        |r| reason = Some(r),
    );
    assert_eq!(clock.len(), 0);
    assert_eq!(paths, [file(1.0).path, WatchedPath::Tree("tree".into())]);
    assert_eq!(reason, Some(STALE));
    check_grace(&state, hour, 3600);
}

#[test]
fn expired_skipped_and_empty_watch_lists() {
    let start = utc(28, 23, 59, 59);
    let mut state = ClientMonitor::start(|| start);
    let mut calls = 0;
    for time in [utc(28, 23, 0, 59), start] {
        state.poll_watches(
            false,
            samples([time, time]),
            |_, _| {
                calls += 1;
                vec![]
            },
            |_| -> Result<f64, ()> { panic!() },
            |_| panic!(),
        );
    }
    assert_eq!(calls, 1);
    let next = utc(29, 0, 0, 1);
    let mut clock = [next; 5].into_iter();
    state.poll_watches(
        false,
        || clock.next().unwrap(),
        |_, _| panic!(),
        |_| -> Result<f64, ()> { panic!() },
        |reason| assert_eq!(reason, Restart::DelayElapsed),
    );
    assert_eq!(clock.len(), 0);
    assert_eq!(state, ClientMonitor::start(|| next));
}

#[test]
fn error_outlives_start_including_its_clock_reads_and_unwind() {
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    struct Error<'a>(&'a Cell<bool>);
    impl Drop for Error<'_> {
        fn drop(&mut self) {
            assert!(!self.0.replace(true));
        }
    }
    let start = utc(28, 1, 1, 0);
    for unwind in [false, true] {
        let mut state = ClientMonitor::start(|| start);
        let dropped = Cell::new(false);
        let mut reads = 0;
        let mut attempts = 0;
        let result = catch_unwind(AssertUnwindSafe(|| {
            state.poll_watches(
                false,
                || {
                    reads += 1;
                    assert!(!dropped.get());
                    start
                },
                |_, _| vec![file(0.0), file(0.0)],
                |_| Err(Error(&dropped)),
                |reason| {
                    assert_eq!(reason, ERROR);
                    assert!(!dropped.get());
                    attempts += 1;
                    if unwind {
                        panic!("start failed");
                    }
                },
            );
        }));
        assert_eq!(result.is_err(), unwind);
        assert!(dropped.get());
        assert_eq!(attempts, 1);
        assert_eq!(reads, if unwind { 3 } else { 6 });
        check_grace(&state, start, if unwind { 1800 } else { 3600 });
    }
}

#[test]
fn unscaled_bypasses_the_whole_conversion() {
    let start = utc(28, 1, 1, 0);
    let mut original = ClientMonitor::start(|| start);
    original.restarted(ERROR, || start);
    for (base, unscaled, read, restart) in [
        (1.0, false, false, false),
        (1.0, true, true, true),
        (f64::MAX, false, true, true),
        (f64::MAX, true, false, false),
        (f64::NAN, false, true, true),
        (f64::NAN, true, true, false),
        (f64::INFINITY, false, true, true),
        (f64::INFINITY, true, false, false),
    ] {
        let mut state = original;
        let mut calls = (false, false);
        state.poll_watches(
            unscaled,
            || start + TimeDelta::seconds(1),
            |_, _| vec![file(base)],
            |_| {
                calls.0 = true;
                Ok::<_, ()>(1.5)
            },
            |reason| {
                assert_eq!(reason, STALE);
                calls.1 = true;
            },
        );
        assert_eq!(calls, (read, restart), "{base} unscaled={unscaled}");
    }
}
