use net_utils::rate_config::{MultiplierStore, TrackedMultiplier};
use net_utils::rate_limiter::{LimitSource, RateBuckets};
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::{
    cell::{Cell, RefCell},
    fmt,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU64,
    rc::Rc,
};

const CONFIG: &str = "file_mod_time_tracker/ip_rate_limiter_alert_config.json";

struct Fixture {
    now: Cell<NaiveDateTime>,
    regular: Cell<bool>,
    write: Cell<Result<(), &'static str>>,
    stamp: Cell<Result<NaiveDateTime, &'static str>>,
    value: Cell<Result<u64, &'static str>>,
    calls: RefCell<Vec<&'static str>>,
    reports: RefCell<Vec<String>>,
}

fn time(ms: u64) -> NaiveDateTime {
    from_unix_millis(ms).unwrap()
}

fn store() -> Rc<Fixture> {
    Rc::new(Fixture {
        now: Cell::new(time(0)),
        regular: Cell::new(true),
        write: Cell::new(Ok(())),
        stamp: Cell::new(Ok(time(100))),
        value: Cell::new(Ok(2)),
        calls: RefCell::default(),
        reports: RefCell::default(),
    })
}

struct Memory(Rc<Fixture>);

impl MultiplierStore for Memory {
    type Error = &'static str;

    fn now(&self) -> NaiveDateTime {
        self.0.now.get()
    }

    fn is_file(&self, path: &str) -> bool {
        assert_eq!(path, CONFIG);
        self.0.calls.borrow_mut().push("stat");
        self.0.regular.get()
    }

    fn write_default(&self, path: &str, value: u64) -> Result<(), Self::Error> {
        assert_eq!((path, value), (CONFIG, 100));
        self.0.calls.borrow_mut().push("write");
        self.0.write.get()
    }

    fn modified(&self, path: &str) -> Result<NaiveDateTime, Self::Error> {
        assert_eq!(path, CONFIG);
        self.0.calls.borrow_mut().push("mtime");
        self.0.stamp.get()
    }

    fn load(&self, path: &str) -> Result<u64, Self::Error> {
        assert_eq!(path, CONFIG);
        self.0.calls.borrow_mut().push("read");
        self.0.value.get()
    }

    fn report(&self, message: fmt::Arguments<'_>) {
        self.0.reports.borrow_mut().push(message.to_string());
    }
}

#[test]
fn absent_file_creates_default_without_reading_and_starts_at_epoch() {
    let data = store();
    data.regular.set(false);
    let mut source = TrackedMultiplier::open(CONFIG.into(), Memory(data.clone()));
    assert_eq!(source.multiplier(), 100);
    assert_eq!(source.last_error(), None);
    assert_eq!(data.calls.take(), ["stat", "write"]);
    data.stamp.set(Ok(time(0)));
    assert!(!source.reload_if_changed());
    assert_eq!(data.calls.take(), ["mtime"]);
    data.stamp.set(Ok(time(1)));
    data.now.set(time(5_001));
    assert!(source.reload_if_changed());
    assert_eq!(source.multiplier(), 2);
}

#[test]
#[should_panic(expected = "write failed")]
fn failure_creating_default_is_fatal() {
    let data = store();
    data.regular.set(false);
    data.write.set(Err("write failed"));
    TrackedMultiplier::open(CONFIG.into(), Memory(data));
}

#[test]
fn initial_failures_retain_error_until_a_successful_read() {
    for fail_stat in [true, false] {
        let data = store();
        if fail_stat {
            data.stamp.set(Err("metadata"));
        } else {
            data.value.set(Err("syntax"));
        }
        let mut source = TrackedMultiplier::open(CONFIG.into(), Memory(data.clone()));
        let error = if fail_stat { "metadata" } else { "syntax" };
        assert_eq!(source.last_error(), Some(&error));
        assert_eq!(source.multiplier(), 100);
        assert_eq!(source.multiplier(), 100);
        assert_eq!(data.reports.borrow().len(), 3);
        assert!(data.reports.borrow()[0].starts_with("could not load file"));
        assert_eq!(
            data.reports.borrow()[2],
            format!("Last load of FileModTimeTracker failed: {error}")
        );
        data.value.set(Ok(0));
        data.stamp.set(Ok(time(1)));
        assert!(source.reload_if_changed());
        assert_eq!(source.multiplier(), 0);
        assert_eq!(source.last_error(), None);
        assert_eq!(data.reports.borrow().len(), 3);
    }
}

#[test]
fn metadata_errors_advance_cadence_but_only_success_advances_version() {
    let data = store();
    let mut source = TrackedMultiplier::open(CONFIG.into(), Memory(data.clone()));
    assert_eq!(data.calls.take(), ["stat", "mtime", "read"]);
    data.value.set(Err("bad version"));
    data.stamp.set(Ok(time(101)));
    assert!(!source.reload_if_changed());
    assert_eq!(data.calls.take(), ["mtime", "read"]);
    assert_eq!(source.multiplier(), 2);
    let diagnostics = data.reports.take();
    assert_eq!(
        diagnostics[0],
        format!("Error updating FileModTimeTracker for {CONFIG}: bad version")
    );
    assert_eq!(diagnostics.len(), 2);
    assert!(diagnostics[0].contains(CONFIG));
    for now in [time(5_000), time(1), time(0)] {
        data.now.set(now);
        assert!(!source.reload_if_changed());
    }
    assert!(data.calls.take().is_empty());
    let tick = time(5_000) + chrono::TimeDelta::nanoseconds(1);
    data.stamp.set(Err("stat failed"));
    data.now.set(tick);
    assert!(!source.reload_if_changed());
    assert_eq!(source.last_error(), Some(&"bad version"));
    assert!(data.reports.take().is_empty());
    data.value.set(Ok(4));
    data.stamp.set(Ok(time(101)));
    data.now.set(time(10_000));
    assert!(!source.reload_if_changed());
    assert_eq!(data.calls.take(), ["mtime"]);
    data.now.set(time(10_001));
    assert!(source.reload_if_changed());
    assert_eq!(source.multiplier(), 4);
    assert_eq!(source.last_error(), None);
    assert_eq!(data.calls.take(), ["mtime", "read"]);
    for (ms, stamp) in [(16_000, 101), (22_000, 99)] {
        data.now.set(time(ms));
        data.stamp.set(Ok(time(stamp)));
        assert!(!source.reload_if_changed());
    }
    assert_eq!(data.calls.take(), ["mtime", "mtime"]);
}

#[test]
fn changed_multiplier_is_used_on_the_first_charge_after_reset() {
    let data = store();
    let source = TrackedMultiplier::open(CONFIG.into(), Memory(data.clone()));
    let mut limiter: RateBuckets<IpAddr, _> = RateBuckets::new(
        "rpc".into(),
        NonZeroU64::new(60).unwrap(),
        |_| false,
        None,
        Some(source),
        None,
    );
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let base = 0x757b12c00;
    assert!(limiter.exceeds(ip, 20, 10, base));
    assert_eq!(limiter.multiplier_limit(&ip), None);
    data.value.set(Ok(1));
    data.stamp.set(Ok(time(101)));
    assert!(limiter.exceeds(ip, 11, 10, base + 60_000));
    assert_eq!(limiter.multiplier_limit(&ip), Some(10));
    assert_eq!(limiter.usage(&ip).unwrap().amount, 11);
}
