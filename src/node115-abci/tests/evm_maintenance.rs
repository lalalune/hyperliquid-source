use node115_abci::engine::{EvmMaintenance, dispatch_evm_maintenance};
use std::sync::{Arc, Mutex};

type Log = Arc<Mutex<Vec<&'static str>>>;

struct Tracked(Log, &'static str);

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(self.1);
    }
}

struct Store {
    log: Log,
    fail: bool,
    fail_after: bool,
    aws_name: Option<u8>,
    panic_at: Option<&'static str>,
}

impl Drop for Store {
    fn drop(&mut self) {
        self.log.lock().unwrap().push("drop task");
    }
}

impl Store {
    fn record(&self, event: &'static str) {
        self.log.lock().unwrap().push(event);
        assert_ne!(self.panic_at, Some(event));
    }

    fn result(&self, error: &'static str) -> Result<(), Tracked> {
        if self.fail {
            Err(Tracked(self.log.clone(), error))
        } else {
            Ok(())
        }
    }
}

impl EvmMaintenance for Store {
    type Archive = Tracked;
    type Error = Tracked;

    fn archive_previous_utc_day(&self) -> Result<Tracked, Tracked> {
        self.record("archive");
        self.result("drop archive error")?;
        Ok(Tracked(self.log.clone(), "drop batch"))
    }

    fn archive_ready(&self) {
        self.record("ready");
    }

    fn archive_failed(&self, error: &Tracked) {
        assert_eq!(error.1, "drop archive error");
        self.record("warn archive");
    }

    fn after_archive(&self) -> Result<(), Tracked> {
        self.record("after");
        if self.fail_after {
            Err(Tracked(self.log.clone(), "drop after error"))
        } else {
            Ok(())
        }
    }

    fn archive_prune_aws_name(&self) -> Option<u8> {
        if self.aws_name.is_some() {
            self.record("config");
        }
        self.aws_name
    }

    fn after_archive_failed(&self, error: Tracked) {
        assert_eq!(error.1, "drop after error");
        self.record("warn after");
    }

    fn prune_lowest(&self, keep: usize) -> Result<(), Tracked> {
        assert_eq!(keep, 100);
        self.record("prune");
        self.result("drop prune error")
    }

    fn prune_failed(&self, error: &Tracked) {
        assert_eq!(error.1, "drop prune error");
        self.record("warn prune");
    }
}

fn events(daily: bool, fail: bool, panic_on_ready: bool) -> Vec<&'static str> {
    run(daily, fail, fail, None, panic_on_ready.then_some("ready"))
}

fn run(
    daily: bool,
    fail: bool,
    fail_after: bool,
    aws_name: Option<u8>,
    panic_at: Option<&'static str>,
) -> Vec<&'static str> {
    let log = Log::default();
    let store = Arc::new(Store {
        log: log.clone(),
        fail,
        fail_after,
        aws_name,
        panic_at,
    });
    let witness = Arc::downgrade(&store);
    let result = std::panic::catch_unwind(move || dispatch_evm_maintenance((store, daily)));
    assert_eq!(result.is_err(), panic_at.is_some());
    assert!(witness.upgrade().is_none());
    let mut events = Arc::into_inner(log).unwrap().into_inner().unwrap();
    assert_eq!(events.pop(), Some("drop task"));
    events
}

#[test]
fn daily_releases_files_before_followup() {
    assert_eq!(
        run(true, false, false, Some(21), None),
        ["archive", "ready", "drop batch", "after"]
    );
}

#[test]
fn daily_warns_and_continues_after_error() {
    assert_eq!(
        events(true, true, false),
        [
            "archive",
            "warn archive",
            "drop archive error",
            "after",
            "warn after",
            "drop after error",
        ]
    );
}

#[test]
fn prune_has_no_daily_side_effects() {
    assert_eq!(events(false, false, false), ["prune"]);
    assert_eq!(
        events(false, true, false),
        ["prune", "warn prune", "drop prune error"]
    );
}

#[test]
fn initializer_panic_releases_batch_and_task_without_followup() {
    assert_eq!(
        events(true, false, true),
        ["archive", "ready", "drop batch"]
    );
}

#[test]
fn archive_prune_warning_uses_only_the_two_solo_tags() {
    for tag in 0..=u8::MAX {
        let mut expected = vec!["archive", "ready", "drop batch", "after", "config"];
        // 0x156413f..0x1564145 adds 0xed to AL then takes unsigned JBE.
        if tag.wrapping_add(0xed) > 1 {
            expected.push("warn after");
        }
        expected.push("drop after error");
        assert_eq!(run(true, false, true, Some(tag), None), expected, "{tag}");
    }
    assert_eq!(
        run(true, true, true, Some(19), None),
        [
            "archive",
            "warn archive",
            "drop archive error",
            "after",
            "config",
            "drop after error"
        ]
    );
}

#[test]
fn config_and_warning_unwind_release_the_error_and_task() {
    for stage in ["config", "warn after"] {
        let mut expected = vec!["archive", "ready", "drop batch", "after", "config"];
        if stage == "warn after" {
            expected.push(stage);
        }
        expected.push("drop after error");
        assert_eq!(run(true, false, true, Some(21), Some(stage)), expected);
    }
}
