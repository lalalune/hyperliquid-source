use node115_base::runtime_utils::{FileModTimeTracker, TrackedFile};
use node115_base::time::{from_unix_millis, modified_time};
use std::fs::{self, File};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Fixture(String);

impl Fixture {
    fn new() -> Self {
        // Two concurrent tests can observe the same system clock tick.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("mtime-{}-{nonce}-{index}", std::process::id()));
        Self(path.to_str().unwrap().to_owned())
    }

    fn stamp(&self, time: SystemTime) {
        File::create(&self.0).unwrap().set_modified(time).unwrap();
        assert_eq!(fs::metadata(&self.0).unwrap().modified().unwrap(), time);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn metadata_boundaries_preserve_errors_and_discard_subseconds() {
    let file = Fixture::new();
    let absent = modified_time(&file.0).unwrap_err();
    assert_eq!(
        absent.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    file.stamp(UNIX_EPOCH - Duration::from_nanos(1));
    assert!(
        modified_time(&file.0)
            .unwrap_err()
            .is::<std::time::SystemTimeError>()
    );
    for secs in [0, 86_399, 86_400, u32::MAX as u64] {
        file.stamp(UNIX_EPOCH + Duration::new(secs, 999_999_999));
        assert_eq!(
            modified_time(&file.0).unwrap(),
            from_unix_millis(secs * 1000).unwrap()
        );
    }
    file.stamp(UNIX_EPOCH + Duration::from_secs(1 << 32));
    assert!(
        modified_time(&file.0)
            .unwrap_err()
            .is::<std::num::TryFromIntError>()
    );
}

#[test]
fn only_strictly_newer_representable_whole_seconds_advance() {
    let mut clock = FileModTimeTracker::new();
    assert!(!clock.observe(999_999_999));
    assert!(!clock.observe(u128::MAX));
    assert!(!clock.observe((1u128 << 32) * 1_000_000_000));
    assert!(clock.observe(42_000_000_000));
    assert!(!clock.observe(42_999_999_999));
    assert!(!clock.observe(41_000_000_000));
    assert!(clock.observe((1u128 << 32) * 1_000_000_000 - 1));
}

#[test]
fn config_load_propagates_the_first_failure_without_a_default() {
    let file = Fixture::new();
    let missing = TrackedFile::<u64>::load_config(file.0.clone(), |_| {
        panic!("metadata must be available before decoding")
    })
    .unwrap_err();
    assert_eq!(
        missing.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );

    // A zero timestamp is valid for the initial load, even though it
    // would not advance a tracker seeded with the epoch.
    file.stamp(UNIX_EPOCH);
    let error = TrackedFile::<u64>::load_config(file.0.clone(), |path| {
        assert_eq!(path, file.0);
        Err(std::io::Error::from(std::io::ErrorKind::InvalidData).into())
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn config_watcher_uses_the_preload_stamp_and_a_fresh_check_gate() {
    let file = Fixture::new();
    let tick = |ms| from_unix_millis(ms).unwrap();
    let stamp = |s| file.stamp(UNIX_EPOCH + Duration::from_secs(s));
    stamp(100);
    let mut source = TrackedFile::load_config(file.0.clone(), |path| {
        assert_eq!(path, file.0);
        stamp(101);
        Ok(10)
    })
    .unwrap();
    assert!(source.last_error().is_none());
    assert_eq!(*source.value(|_| unreachable!()), 10);
    assert!(source.reload_if_changed(&tick(0), |_| Ok(11), |_| unreachable!()));
    stamp(102);
    assert!(!source.reload_if_changed(&tick(5000), |_| unreachable!(), |_| unreachable!()));
    assert!(source.reload_if_changed(&tick(5001), |_| Ok(12), |_| unreachable!()));
    assert_eq!(*source.value(|_| unreachable!()), 12);
}

#[test]
fn config_watcher_keeps_the_initial_whole_second() {
    let file = Fixture::new();
    file.stamp(UNIX_EPOCH + Duration::from_secs(100));
    let mut source = TrackedFile::load_config(file.0.clone(), |_| Ok(7)).unwrap();
    file.stamp(UNIX_EPOCH + Duration::new(100, 999_999_999));
    assert!(!source.reload_if_changed(
        &from_unix_millis(0).unwrap(),
        |_| unreachable!(),
        |_| unreachable!()
    ));
    assert_eq!(*source.value(|_| unreachable!()), 7);
}

#[test]
fn polling_retries_a_failed_version_and_keeps_a_usable_value() {
    let file = Fixture::new();
    let tick = |ms| from_unix_millis(ms).unwrap();
    let path = &file.0;
    let mut source = TrackedFile::new(path.clone(), 10, 1.0).unwrap();
    let skipped = |source: &mut TrackedFile<i32>, ms| {
        assert!(!source.reload_if_changed(&tick(ms), |_| unreachable!(), |_| unreachable!()));
    };
    skipped(&mut source, 0);
    file.stamp(UNIX_EPOCH + Duration::from_secs(20));
    skipped(&mut source, 1000);
    assert!(!source.reload_if_changed(
        &tick(1001),
        |p| {
            assert_eq!(p, path);
            anyhow::bail!("invalid entry")
        },
        |msg| assert_eq!(
            msg.to_string(),
            format!("Error updating FileModTimeTracker for {path}: invalid entry")
        )
    ));
    assert_eq!(
        *source.value(|msg| assert_eq!(
            msg.to_string(),
            "Last load of FileModTimeTracker failed: invalid entry"
        )),
        10
    );
    fs::remove_file(path).unwrap();
    skipped(&mut source, 2002);
    assert_eq!(source.last_error().unwrap().to_string(), "invalid entry");
    file.stamp(UNIX_EPOCH + Duration::from_secs(20));
    skipped(&mut source, 3002);
    assert!(source.reload_if_changed(&tick(3003), |_| Ok(11), |_| unreachable!()));
    assert!(source.last_error().is_none());
    assert_eq!(*source.value(|_| unreachable!()), 11);
    file.stamp(UNIX_EPOCH + Duration::new(20, 999_999_999));
    skipped(&mut source, 4004);
    file.stamp(UNIX_EPOCH + Duration::from_secs(19));
    skipped(&mut source, 5005);
    file.stamp(UNIX_EPOCH + Duration::from_secs(21));
    assert!(source.reload_if_changed(&tick(6006), |_| Ok(12), |_| unreachable!()));
    assert_eq!(*source.value(|_| unreachable!()), 12);
}

#[test]
fn missing_before_and_after_the_stamp_have_different_error_effects() {
    use node115_base::file_read::{Document, read_document};

    let file = Fixture::new();
    let write = |seconds, data: &[u8]| {
        fs::write(&file.0, data).unwrap();
        File::open(&file.0)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
            .unwrap();
    };
    let load = |path: &str| -> anyhow::Result<u8> {
        let Document::Text(text) = read_document(path.to_owned())? else {
            unreachable!()
        };
        text.parse().map_err(|_| anyhow::anyhow!("invalid data"))
    };
    let tick = |ms| from_unix_millis(ms).unwrap();
    let mut source = TrackedFile::new(file.0.clone(), 0, 1.0).unwrap();
    write(10, b"7");
    assert!(source.reload_if_changed(&tick(0), load, |_| unreachable!()));

    fs::remove_file(&file.0).unwrap();
    assert!(!source.reload_if_changed(&tick(1001), |_| unreachable!(), |_| unreachable!()));
    assert_eq!(*source.value(|_| unreachable!()), 7);
    assert!(source.last_error().is_none());

    write(11, b"8");
    let mut update = String::new();
    assert!(!source.reload_if_changed(
        &tick(2002),
        |path| {
            fs::remove_file(path)?;
            load(path)
        },
        |msg| update = msg.to_string(),
    ));
    let missing = format!("missing file: {}", file.0);
    assert_eq!(
        update,
        format!(
            "Error updating FileModTimeTracker for {}: {missing}",
            file.0
        )
    );
    assert_eq!(source.last_error().unwrap().to_string(), missing);
    assert_eq!(*source.value(|_| {}), 7);

    write(11, &[0xff]);
    assert!(!source.reload_if_changed(&tick(3003), load, |_| {}));
    let error = source.last_error().unwrap().to_string();
    assert!(error.starts_with(&format!("read_to_string: {}: ", file.0)));
    assert_eq!(*source.value(|_| {}), 7);

    write(11, b"8!");
    assert!(!source.reload_if_changed(&tick(4004), load, |_| {}));
    let mut cached = String::new();
    assert_eq!(*source.value(|msg| cached = msg.to_string()), 7);
    assert_eq!(
        cached,
        "Last load of FileModTimeTracker failed: invalid data"
    );
    write(11, b"8");
    assert!(source.reload_if_changed(&tick(5005), load, |_| unreachable!()));
    assert_eq!(*source.value(|_| unreachable!()), 8);
    assert!(source.last_error().is_none());
}

#[test]
fn failed_reload_limits_the_whole_report_but_keeps_the_error() {
    let file = Fixture::new();
    let mut source = TrackedFile::new(file.0.clone(), 0, 1.0).unwrap();
    file.stamp(UNIX_EPOCH + Duration::from_secs(1));
    let prefix = format!("Error updating FileModTimeTracker for {}: ", file.0);
    let body = "x".repeat(9_999 - prefix.len());
    for (ms, tail, expected) in [(0, "", ""), (1001, "y", "y[...]"), (2002, "é", "[...]")] {
        let error = format!("{body}{tail}");
        let mut update = String::new();
        assert!(!source.reload_if_changed(
            &from_unix_millis(ms).unwrap(),
            |_| Err(anyhow::Error::msg(error.clone())),
            |msg| update = msg.to_string(),
        ));
        assert_eq!(source.last_error().unwrap().to_string(), error);
        assert_eq!(update.len(), 9_999 + expected.len());
        assert_eq!(update, format!("{prefix}{body}{expected}"));
    }
}

#[test]
fn latency_reports_failed_loads_only_for_fields_read() {
    use node115_base::guards::{EmaTracker, LatencyFault, LatencyLimits};

    let file = Fixture::new();
    file.stamp(UNIX_EPOCH + Duration::from_secs(1));
    let time = from_unix_millis(0).unwrap();
    let now = from_unix_millis(180_500).unwrap();
    let high = 0.5_f64.next_up();
    let stale = Some(LatencyFault::Stale(180.5));
    for (sample, max, enforce, expected, reads) in [
        (Some(high), 0.5, true, Some(LatencyFault::High(high)), 2),
        (Some(high), 0.5, false, stale, 2),
        (Some(0.5), 0.5, true, stale, 1),
        (Some(high), f64::NAN, true, stale, 1),
        (Some(f64::INFINITY), 0.5, true, stale, 1),
        (None, 0.5, true, Some(LatencyFault::Absent), 0),
    ] {
        let limits = LatencyLimits { max, enforce };
        let mut source = TrackedFile::new(file.0.clone(), limits, 1.).unwrap();
        let mut tracker = EmaTracker::new(1.);
        let row = sample.map(|value| {
            tracker.update(value, time);
            (&tracker, time)
        });
        assert_eq!(source.latency_fault(row, now, |_| unreachable!()), expected);
        assert!(!source.reload_if_changed(&now, |_| anyhow::bail!("bad limits"), |_| {}));
        let mut reports = Vec::new();
        let fault = source.latency_fault(row, now, |args| reports.push(args.to_string()));
        assert_eq!(fault, expected);
        assert_eq!(
            reports,
            vec!["Last load of FileModTimeTracker failed: bad limits"; reads]
        );
    }
}
