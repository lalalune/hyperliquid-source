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
    panic_on_ready: bool,
}

impl Store {
    fn record(&self, event: &'static str) {
        self.log.lock().unwrap().push(event);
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
        assert!(!self.panic_on_ready, "initializer failed");
    }

    fn archive_failed(&self, error: &Tracked) {
        assert_eq!(error.1, "drop archive error");
        self.record("warn archive");
    }

    fn after_archive(&self) -> Result<(), Tracked> {
        self.record("after");
        self.result("drop after error")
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
    let log = Log::default();
    let store = Arc::new(Store {
        log: log.clone(),
        fail,
        panic_on_ready,
    });
    let witness = Arc::downgrade(&store);
    let result = std::panic::catch_unwind(move || dispatch_evm_maintenance((store, daily)));
    assert_eq!(result.is_err(), panic_on_ready);
    assert!(witness.upgrade().is_none());
    Arc::into_inner(log).unwrap().into_inner().unwrap()
}

#[test]
fn daily_releases_files_before_followup() {
    assert_eq!(
        events(true, false, false),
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
