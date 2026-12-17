use chrono::{NaiveDate, TimeDelta};
use node115_base::crit_msg::{RepeatDecision::*, RepeatState};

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
