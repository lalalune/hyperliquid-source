use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use node115_base::crit_msg::{RepeatDecision::*, RepeatState};
use node115_base::lock_id::CodeLocation;
use node115_base::repeat_throttle::{RepeatDecision as Plain, RepeatThrottle};

#[test]
fn long_gate_skips_short_gate_and_preserves_pending_repeats() {
    let start = NaiveDate::from_ymd_opt(2024, 2, 29)
        .unwrap()
        .and_hms_opt(23, 59, 59)
        .unwrap();
    let mut state = RepeatState::default();
    let mut at = |ns| state.record(&(start + TimeDelta::nanoseconds(ns)));
    assert_eq!(at(0), Proceed);
    assert_eq!(at(0), Drain(0));
    assert_eq!(at(1_000_000_000), Suppress);
    assert_eq!(at(1_000_000_001), Drain(1));

    // At exactly 300 s only the short gate opens. Its next deadline
    // coincides with the next long-gate success below.
    assert_eq!(at(300_000_000_000), Drain(0));
    assert_eq!(at(300_000_000_000), Suppress);
    assert_eq!(at(301_000_000_000), Proceed);
    assert_eq!(at(301_000_000_000), Suppress);
    assert_eq!(at(301_000_000_001), Drain(2));
}

const SITE: CodeLocation = CodeLocation {
    fln: "site",
    line: 2,
};

#[test]
fn ignored_short_drain_returns_to_the_effective_key() {
    let mut table = RepeatThrottle::default();
    let now = NaiveDateTime::MIN;
    let deadline = now + TimeDelta::seconds(1);
    let later = deadline + TimeDelta::nanoseconds(1);
    assert_eq!(table.record(SITE, true, false, &now), Plain::Primary);
    assert_eq!(table.record(SITE, false, true, &now), Plain::Drain(0));
    assert_eq!(
        table.record_with_ignore(SITE, true, true, &deadline, || unreachable!()),
        Suppress
    );
    assert_eq!(
        table.record_with_ignore(SITE, false, true, &later, || true),
        Ignored
    );
    assert_eq!(table.record(SITE, false, false, &later), Plain::Primary);
    assert_eq!(table.record(SITE, true, false, &later), Plain::Drain(1));
    assert_eq!(table.record(SITE, true, true, &later), Plain::Suppress);
}

#[test]
fn ignored_long_hit_preserves_both_short_deadline_and_pending_count() {
    let mut table = RepeatThrottle::default();
    let start = NaiveDateTime::MIN;
    let mut event = |seconds, ignored| {
        table.record_with_ignore(
            SITE,
            false,
            false,
            &(start + TimeDelta::seconds(seconds)),
            || ignored,
        )
    };
    assert_eq!(event(0, false), Proceed);
    assert_eq!(event(300, false), Drain(0));
    assert_eq!(event(300, false), Suppress);
    assert_eq!(event(301, true), Ignored);
    assert_eq!(event(301, false), Proceed);
    assert_eq!(event(301, false), Suppress);
    assert_eq!(event(302, false), Drain(2));
}
