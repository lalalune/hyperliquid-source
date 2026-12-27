use super::*;
use base::boundary::Cadence;
use node115_base::time::from_unix_millis;
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

thread_local! {
    static RESETS: Cell<usize> = const { Cell::new(0) };
    static OBSERVATIONS: Cell<usize> = const { Cell::new(0) };
    static FAIL: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn reset_event() {
    RESETS.set(RESETS.get() + 1);
    assert_ne!(FAIL.get(), Some(report::RESET));
}

pub(super) fn observer_event() {
    OBSERVATIONS.set(OBSERVATIONS.get() + 1);
    assert_ne!(FAIL.get(), Some(report::OBSERVE));
}

fn fixture() -> (Exemptions, Mutex<RateBuckets>, Key20) {
    RESETS.set(0);
    OBSERVATIONS.set(0);
    FAIL.set(None);
    let group = Exemptions {
        opaque: [0; 2],
        keys: BTreeSet::new(),
    };
    let buckets = RateBuckets {
        alert: Some(AlertConfig {
            bucket_limit_mult_threshold: 2.0,
        }),
        name: String::new(),
        source: Some(Source {
            path: String::new(),
            modified: NaiveDateTime::default(),
            value: 2,
            checks: Cadence::new(5.0),
            error: Some(anyhow::Error::msg("synthetic read error")),
        }),
        observer: Some(Output {
            owner: Vec::new(),
            unresolved: [0; 152],
        }),
        usage: HashMap::new(),
        window: Period {
            millis: 1000.try_into().unwrap(),
            last: 0,
        },
        exempt: |_| false,
        over_multiplier: HashMap::new(),
        rejected: HashSet::new(),
        alerts: HashMap::new(),
    };
    (group, Mutex::new(buckets), Key20([7; 20]))
}

#[test]
fn tree_match_and_callback_bypass_at_different_points() {
    let (mut group, counters, key) = fixture();
    let now = from_unix_millis(2345).unwrap();
    for n in 0..32 {
        group.keys.insert(Key20([n; 20]));
    }
    assert!(!peer_check(&group, &counters, key, 1, 0, &now));
    assert_eq!(RESETS.get(), 0);
    assert_eq!(counters.lock().window.last, 0);
    group.keys.remove(&key);
    counters.lock().exempt = |_| true;
    assert!(!peer_check(&group, &counters, key, 1, 0, &now));
    assert_eq!(RESETS.get(), 1);
    assert_eq!(counters.lock().window.last, 2);
    assert!(counters.lock().usage.is_empty());
}

#[test]
fn clock_does_not_advance_on_same_or_earlier_bucket() {
    let (_, counters, _) = fixture();
    let period = &mut counters.lock().window;
    for (millis, due) in [(999, false), (1000, true), (1999, false), (0, false)] {
        assert_eq!(period.advance(&from_unix_millis(millis).unwrap()), due);
    }
    assert_eq!(
        period.last_bucket_start_time(),
        from_unix_millis(1000).unwrap()
    );
}

#[test]
fn minimum_charge_strict_thresholds_and_first_rejection() {
    let (group, counters, key) = fixture();
    let time = from_unix_millis(0).unwrap();
    for (amount, reject) in [(0, false), (9, false), (10, true)] {
        assert_eq!(peer_check(&group, &counters, key, amount, 1, &time), reject);
    }
    {
        let b = counters.lock();
        assert_eq!((b.usage[&key].amount, b.usage[&key].requests), (20, 3));
        assert!(b.alerts.is_empty() && b.over_multiplier.is_empty());
    }
    assert!(peer_check(&group, &counters, key, 1, 1, &time));
    let b = counters.lock();
    assert_eq!((b.alerts[&key], b.over_multiplier[&key]), (10, 10));
    assert_eq!(OBSERVATIONS.get(), 1);
    assert!(b.source.as_ref().unwrap().error.is_some());
}

#[test]
fn wrapping_budget_signed_float_and_unsigned_rejection() {
    let (group, counters, key) = fixture();
    let now = from_unix_millis(0).unwrap();
    // Ten times 2^62 has bit 63 set. Only the floating alert sees it as negative.
    assert!(!peer_check(&group, &counters, key, 1, 1 << 62, &now));
    assert_eq!(counters.lock().alerts[&key], 1 << 63);
    assert!(counters.lock().over_multiplier.is_empty());
    assert!(peer_check(&group, &counters, key, 1, 1 << 63, &now));
    assert_eq!(counters.lock().over_multiplier[&key], 0);
}

#[test]
fn counters_and_product_saturate_and_unordered_alert_does_not_fire() {
    let (group, counters, key) = fixture();
    let now = from_unix_millis(0).unwrap();
    {
        let mut b = counters.lock();
        b.usage.insert(
            key,
            Usage {
                amount: u64::MAX - 1,
                requests: u64::MAX,
            },
        );
        b.alert.as_mut().unwrap().bucket_limit_mult_threshold = f64::NAN;
        b.source.as_mut().unwrap().value = u64::MAX;
        b.observer = None;
    }
    assert!(peer_check(&group, &counters, key, 2, 1, &now));
    let b = counters.lock();
    assert_eq!(
        (b.usage[&key].amount, b.usage[&key].requests),
        (u64::MAX, u64::MAX)
    );
    assert!(b.alerts.is_empty() && b.over_multiplier.is_empty());
    assert_eq!(OBSERVATIONS.get(), 0);
}

#[test]
fn unwind_releases_lock_without_reversing_stores() {
    let (group, counters, key) = fixture();
    let now = from_unix_millis(1000).unwrap();
    for point in [report::RESET, report::OBSERVE] {
        FAIL.set(Some(point));
        let result = catch_unwind(AssertUnwindSafe(|| {
            peer_check(&group, &counters, key, 1, 0, &now)
        }));
        assert!(result.is_err());
        let b = counters.try_lock().expect("mutex released on unwind");
        assert_eq!(b.window.last, 1);
        assert_eq!(b.rejected.contains(&key), point == report::OBSERVE);
    }
    FAIL.set(None);
}
