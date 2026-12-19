//! #115 0x57d2200: load a watched file or fall back to a default value.
//! Expectations come from the static trace in
//! research/work-items/RE-001-node115-foundation-file-tracker-default.
use node115_base::runtime_utils::TrackedFile;
use node115_base::time::from_unix_millis;
use std::cell::{Cell, RefCell};
use std::fs::{self, File};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Fixture(String);

impl Fixture {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("default-{tag}-{}-{nonce}", std::process::id()));
        Self(path.to_str().unwrap().to_owned())
    }

    fn stamp(&self, seconds: u64) {
        File::create(&self.0)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_dir(&self.0);
    }
}

/// Calls made by the constructor, in order.
#[derive(Default)]
struct Calls {
    log: RefCell<Vec<String>>,
    reports: RefCell<Vec<String>>,
    defaults: Cell<u32>,
}

impl Calls {
    fn run(&self, path: &str, create: bool, load: anyhow::Result<u32>, write: anyhow::Result<()>) -> TrackedFile<u32> {
        TrackedFile::load_or_default(
            path.to_owned(),
            create,
            || {
                self.defaults.set(self.defaults.get() + 1);
                7
            },
            |p| {
                self.log.borrow_mut().push(format!("load {}", p == path));
                load
            },
            |v, p| {
                self.log.borrow_mut().push(format!("write {v} {}", p == path));
                write
            },
            |message| self.reports.borrow_mut().push(message.to_string()),
        )
    }

    fn value(&self, file: &TrackedFile<u32>) -> (u32, Vec<String>) {
        let mut seen = Vec::new();
        let v = *file.value(|m| seen.push(m.to_string()));
        (v, seen)
    }
}

#[test]
fn missing_file_uses_the_default_without_loading_or_reporting() {
    let file = Fixture::new("missing");
    let calls = Calls::default();
    let tracked = calls.run(&file.0, false, Ok(1), Ok(()));
    assert_eq!(calls.value(&tracked), (7, vec![]));
    assert!(tracked.last_error().is_none());
    assert!(calls.log.borrow().is_empty());
    assert!(calls.reports.borrow().is_empty());
    assert_eq!(calls.defaults.get(), 1);
    assert!(fs::metadata(&file.0).is_err());
}

#[test]
fn missing_file_with_create_writes_the_default_once() {
    let file = Fixture::new("create");
    let calls = Calls::default();
    let tracked = calls.run(&file.0, true, Ok(1), Ok(()));
    assert_eq!(calls.value(&tracked), (7, vec![]));
    assert_eq!(*calls.log.borrow(), ["write 7 true"]);
    assert!(calls.reports.borrow().is_empty());
}

#[test]
fn failed_create_panics_with_the_unwrap_message() {
    let file = Fixture::new("panic");
    let calls = Calls::default();
    let panic = catch_unwind(AssertUnwindSafe(|| calls.run(&file.0, true, Ok(1), Err(anyhow::anyhow!("disk full"))))).unwrap_err();
    let text = panic.downcast_ref::<String>().unwrap();
    assert!(text.starts_with("called `Result::unwrap()` on an `Err` value: "), "{text}");
    assert!(text.contains("disk full"));
}

#[test]
fn a_directory_is_not_a_regular_file() {
    let file = Fixture::new("dir");
    fs::create_dir(&file.0).unwrap();
    let calls = Calls::default();
    let tracked = calls.run(&file.0, false, Ok(1), Ok(()));
    assert_eq!(calls.value(&tracked), (7, vec![]));
    assert!(calls.log.borrow().is_empty());
}

#[test]
fn loaded_file_wins_and_is_never_written() {
    let file = Fixture::new("loaded");
    file.stamp(1_000);
    let calls = Calls::default();
    let mut tracked = calls.run(&file.0, true, Ok(3), Ok(()));
    assert_eq!(calls.value(&tracked), (3, vec![]));
    assert_eq!(*calls.log.borrow(), ["load true"]);
    assert!(calls.reports.borrow().is_empty());
    assert_eq!(calls.defaults.get(), 0);
    // The loaded stamp is the file's: the same file is not reloaded.
    let now = from_unix_millis(10_000_000).unwrap();
    assert!(!tracked.reload_if_changed(&now, |_| Ok(4), |_| panic!("no report")));
}

#[test]
fn load_failure_reports_once_and_keeps_the_error() {
    let file = Fixture::new("broken");
    file.stamp(1_000);
    let calls = Calls::default();
    let mut tracked = calls.run(&file.0, true, Err(anyhow::anyhow!("bad json")), Ok(()));
    assert_eq!(*calls.log.borrow(), ["load true"]);
    assert_eq!(*calls.reports.borrow(), ["could not load file, using default value. Error: bad json"]);
    assert_eq!(tracked.last_error().unwrap().to_string(), "bad json");
    assert_eq!(
        calls.value(&tracked),
        (7, vec!["Last load of FileModTimeTracker failed: bad json".to_owned()])
    );
    // The stamp stayed at the epoch: the unchanged file is retried on the first check.
    let now = from_unix_millis(10_000_000).unwrap();
    assert!(tracked.reload_if_changed(&now, |_| Ok(5), |_| panic!("no report")));
    assert_eq!(calls.value(&tracked), (5, vec![]));
}

#[test]
fn load_failure_report_is_limited_with_its_prefix() {
    let file = Fixture::new("long");
    file.stamp(1_000);
    let calls = Calls::default();
    let long = "x".repeat(20_000);
    let _ = calls.run(&file.0, false, Err(anyhow::anyhow!(long)), Ok(()));
    let report = calls.reports.borrow()[0].clone();
    assert_eq!(report.len(), 10_000 + "[...]".len());
    assert!(report.starts_with("could not load file, using default value. Error: xxx"));
    assert!(report.ends_with("x[...]"));
}
