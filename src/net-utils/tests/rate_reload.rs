//! #115 0x477dea0, 0x57d32a0 and 0x59db573. All failures are synthetic.
use net_utils::{
    rate_config::{MultiplierStore, ReportOptions, TrackedMultiplier},
    rate_limiter::LimitSource,
};
use node115_base::time::{NaiveDateTime, from_unix_millis};
use std::{
    cell::{Cell, RefCell},
    fmt,
    panic::{AssertUnwindSafe, Location, catch_unwind},
};

#[derive(Debug, Default)]
struct Fixture {
    now: Cell<u64>,
    writes: Cell<usize>,
    loads: Cell<usize>,
    load_site: Cell<u32>,
    report_site: Cell<u32>,
    messages: RefCell<Vec<String>>,
    error: RefCell<Option<String>>,
    dropped: RefCell<Vec<String>>,
    fail_drop: Cell<bool>,
    fail_report: Cell<bool>,
    fail_load: Cell<bool>,
    missing: Cell<bool>,
}

#[derive(Debug)]
struct Fault<'a>(&'a Fixture, String);

impl fmt::Display for Fault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}

impl Drop for Fault<'_> {
    fn drop(&mut self) {
        self.0.dropped.borrow_mut().push(self.1.clone());
        assert!(!self.0.fail_drop.replace(false), "injected drop failure");
    }
}

struct Store<'a>(&'a Fixture);

impl<'a> MultiplierStore for Store<'a> {
    type Error = Fault<'a>;

    fn now(&self) -> NaiveDateTime {
        from_unix_millis(self.0.now.get()).unwrap()
    }

    fn is_file(&self, _: &str) -> bool {
        !self.0.missing.get()
    }

    fn write_default(&self, _: &str, value: u64) -> Result<(), Self::Error> {
        assert_eq!(value, 100);
        self.0.writes.set(self.0.writes.get() + 1);
        Ok(())
    }

    fn modified(&self, _: &str) -> Result<NaiveDateTime, Self::Error> {
        Ok(from_unix_millis(1_000).unwrap())
    }

    fn load(&self, _: &str) -> Result<u64, Self::Error> {
        self.0.load_site.set(Location::caller().line());
        self.0.loads.set(self.0.loads.get() + 1);
        assert!(!self.0.fail_load.get(), "injected load failure");
        match self.0.error.take() {
            Some(text) => Err(Fault(self.0, text)),
            None => Ok(7),
        }
    }

    fn report_with(&self, options: ReportOptions, message: fmt::Arguments<'_>) {
        assert_eq!(options.context, None);
        assert_eq!(
            [
                options.flag_10,
                options.flag_11,
                options.flag_12,
                options.flag_13,
                options.flag_14,
                options.flag_15
            ],
            [false; 6]
        );
        self.report(message);
    }

    fn report(&self, message: fmt::Arguments<'_>) {
        self.0.report_site.set(Location::caller().line());
        self.0.messages.borrow_mut().push(message.to_string());
        assert!(!self.0.fail_report.get(), "injected report failure");
    }
}

#[test]
fn limits_cover_the_entire_warning_and_leave_the_saved_error_intact() {
    let initial = "could not load file, using default value. Error: ";
    let last = "Last load of FileModTimeTracker failed: ";
    let update = "Error updating FileModTimeTracker for ";
    let f = Fixture::default();
    let error = "a".repeat(10_000 - initial.len());
    f.error.replace(Some(error.clone()));
    let path = "p".repeat(9_999 - update.len());
    let initial_site = line!() + 1;
    let mut tracker = TrackedMultiplier::open(format!("{path}é"), Store(&f));
    assert_eq!(f.load_site.get(), initial_site);
    assert_eq!(tracker.multiplier(), 100);
    assert_eq!(
        f.messages.take(),
        [format!("{initial}{error}[...]"), format!("{last}{error}")]
    );
    let long = "🦀".repeat(3_000);
    f.error.replace(Some(long.clone()));
    let site = line!() + 1;
    assert!(!tracker.reload_if_changed());
    assert_eq!(f.load_site.get(), site);
    assert_eq!(f.report_site.get(), site);
    assert_eq!(tracker.last_error().unwrap().1, long);
    assert_eq!(tracker.multiplier(), 100);
    let prefix = &long[..10_000 - last.len()];
    assert_eq!(
        f.messages.take(),
        [
            format!("{update}{path}[...]"),
            format!("{last}{prefix}[...]")
        ]
    );
}

#[test]
fn failures_before_error_replacement_preserve_the_old_error() {
    for in_report in [false, true] {
        let f = Fixture::default();
        f.error.replace(Some("old".into()));
        let mut tracker = TrackedMultiplier::open("config".into(), Store(&f));
        f.error.replace(Some("next".into()));
        f.fail_load.set(!in_report);
        f.fail_report.set(in_report);
        assert!(catch_unwind(AssertUnwindSafe(|| tracker.reload_if_changed())).is_err());
        assert_eq!(tracker.last_error().unwrap().1, "old");
        assert_eq!(
            f.dropped.take(),
            if in_report { vec!["next"] } else { vec![] }
        );
        assert!(!tracker.reload_if_changed());
        assert_eq!(f.loads.get(), 2);
        f.fail_load.set(false);
        f.fail_report.set(false);
        f.error.take();
        f.now.set(5_001);
        assert!(tracker.reload_if_changed());
        assert_eq!(f.dropped.take(), ["old"]);
    }
}

#[test]
fn old_error_drop_unwind_installs_the_replacement_or_clears_it() {
    for failed in [true, false] {
        let f = Fixture::default();
        f.error.replace(Some("old".into()));
        let mut tracker = TrackedMultiplier::open("config".into(), Store(&f));
        f.error.replace(failed.then(|| "next".into()));
        f.fail_drop.set(true);
        assert!(catch_unwind(AssertUnwindSafe(|| tracker.reload_if_changed())).is_err());
        assert_eq!(f.dropped.take(), ["old"]);
        assert_eq!(
            tracker.last_error().map(|e| e.1.as_str()),
            failed.then_some("next")
        );
        assert_eq!(tracker.multiplier(), if failed { 100 } else { 7 });
        f.now.set(5_001);
        assert_eq!(tracker.reload_if_changed(), failed);
        assert_eq!(f.loads.get(), if failed { 3 } else { 2 });
        assert_eq!(tracker.multiplier(), 7);
        assert_eq!(f.dropped.take(), if failed { vec!["next"] } else { vec![] });
    }
}

// Use a fresh argument cache for each branch. The trailing slash is invalid
// only if the target path actually attempts to initialize that cache.
#[test]
fn argument_cache_is_checked_before_creation_and_after_success_only() {
    const MODE: &str = "NET_UTILS_TEST_RELOAD_CACHE";
    let Ok(mode) = std::env::var(MODE) else {
        for mode in ["create", "read", "reload"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .env(MODE, mode)
                .args([
                    "--exact",
                    "argument_cache_is_checked_before_creation_and_after_success_only",
                    "--skip",
                    "/cham/",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        }
        return;
    };

    let f = Fixture::default();
    if mode == "reload" {
        f.error.replace(Some("initial".into()));
        let mut tracker = TrackedMultiplier::open("config".into(), Store(&f));
        f.error.replace(Some("next".into()));
        assert!(!tracker.reload_if_changed());
        assert_eq!(tracker.multiplier(), 100);
        f.now.set(5_001);
        assert!(catch_unwind(AssertUnwindSafe(|| tracker.reload_if_changed())).is_err());
        assert_eq!(tracker.multiplier(), 7);
        assert!(tracker.last_error().is_none());
        assert_eq!(f.dropped.take(), ["initial", "next"]);
        f.now.set(10_002);
        assert!(!tracker.reload_if_changed());
        assert_eq!(f.loads.get(), 3);
    } else {
        f.missing.set(mode == "create");
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                TrackedMultiplier::open("config".into(), Store(&f))
            }))
            .is_err()
        );
        assert_eq!(f.writes.get(), 0);
        assert_eq!(f.loads.get(), usize::from(mode == "read"));
    }
}
