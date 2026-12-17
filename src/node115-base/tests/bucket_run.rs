use node115_base::bucket_guard::{BucketGuard, BucketObserver};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug)]
struct Sample {
    name: String,
    threshold: f64,
    secondary: Option<f64>,
    limit: u64,
    counts: Vec<u64>,
}

impl BucketObserver for Sample {
    fn create(threshold: f64, name: &str) -> Self {
        Self {
            name: name.to_owned(),
            threshold,
            secondary: None,
            limit: 1000,
            counts: Vec::new(),
        }
    }

    fn configure(mut self, secondary: f64, limit: u64) -> Self {
        assert_eq!(self.secondary.replace(secondary), None);
        self.limit = limit;
        self
    }

    fn record(&mut self, count: u64, seconds: f64) {
        assert!(seconds.is_finite() && seconds >= 0.0);
        self.counts.push(count);
    }
}

#[test]
fn work_precedes_observer_lock_and_only_first_settings_apply() {
    let mut guard = BucketGuard::new(100);
    let table = Mutex::new(BTreeMap::<String, Sample>::new());
    for (ms, threshold, secondary, due) in [
        (99, 0.1, 0.2, false),
        (100, 0.01, 0.05, true),
        (199, 0.1, 0.2, false),
        (400, 0.03, 0.7, true),
        (300, 0.1, 0.2, false),
    ] {
        let decision = guard.decide(ms, "reset_counters", threshold, secondary);
        let mut calls = 0;
        let ran = decision.run(
            || {
                assert_eq!(guard.last_bucket, ms / 100);
                assert!(table.try_lock().is_ok());
                calls += 1;
            },
            || {
                assert!(due);
                table.lock().unwrap()
            },
        );
        assert_eq!((ran, calls), (due, u32::from(due)));
    }
    let table = table.lock().unwrap();
    assert_eq!(table.len(), 1);
    let sample = &table["reset_counters"];
    assert_eq!(sample.name, "bucket_guard/reset_counters");
    assert_eq!(
        (sample.threshold, sample.secondary, sample.limit),
        (0.01, Some(0.05), 10)
    );
    assert_eq!(sample.counts, [1, 1]);
}

#[test]
fn unwind_consumes_bucket_without_recording_or_acquiring() {
    let mut guard = BucketGuard::new(10);
    let mut table = BTreeMap::<String, Sample>::new();
    let decision = guard.decide(10, "sample", 0.03, 0.05);
    let result = std::panic::catch_unwind(|| {
        decision.run(
            || panic!("work"),
            || -> &mut BTreeMap<String, Sample> { panic!("lock") },
        )
    });
    assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"work"));
    assert!(
        !guard
            .decide(10, "sample", 0.03, 0.05)
            .run(|| panic!(), || &mut table)
    );
    assert!(table.is_empty());
    assert!(
        guard
            .decide(20, "sample", 0.03, 0.05)
            .run(|| (), || &mut table)
    );
    assert_eq!(table["sample"].counts, [1]);
}

#[test]
fn independent_guards_share_exact_names_only() {
    let mut table = BTreeMap::<String, Sample>::new();
    for name in ["sample", "Sample", "sample"] {
        assert!(
            BucketGuard::new(1)
                .decide(1, name, 0.03, 0.05)
                .run(|| (), || &mut table)
        );
    }
    assert_eq!(table["sample"].counts, [1, 1]);
    assert_eq!(table["Sample"].counts, [1]);
}
