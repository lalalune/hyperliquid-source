//! Node #115 0x1565f40. Keep read counts observable and use no real clocks or files.
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use node115_base::client_monitor::{ClientMonitor, POLL_INTERVAL, Restart};
use node115_base::production::ClientRestart;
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
