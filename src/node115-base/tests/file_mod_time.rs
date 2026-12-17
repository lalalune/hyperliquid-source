use node115_base::runtime_utils::{FileModTimeTracker, TrackedFile};
use node115_base::time::{from_unix_millis, modified_time};
use std::fs::{self, File};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Fixture(String);

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("mtime-{}-{nonce}", std::process::id()));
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
