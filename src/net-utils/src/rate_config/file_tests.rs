use super::*;
use crate::rate_limiter::{LimitSource, RateBuckets};
use std::{
    cell::RefCell,
    io::Write,
    net::IpAddr,
    num::NonZeroU64,
    os::unix::fs::symlink,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

const FIELD: &str = "bucket_limit_mult_threshold";
const DEFAULT_JSON: &str = "{\n  \"bucket_limit_mult_threshold\": 100\n}";

struct Fixture {
    home: String,
    path: String,
}

impl Fixture {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("ip config #115 {:016x}", rand::random::<u64>()));
        let home = root.to_str().unwrap().to_owned();
        let path = format!("{home}/file_mod_time_tracker/ip_rate_limiter_alert_config.json");
        fs::create_dir(&home).unwrap();
        fs::create_dir(root.join("file_mod_time_tracker")).unwrap();
        Self { home, path }
    }

    fn set(&self, text: &[u8], seconds: u64, nanos: u32) {
        let mut file = fs::File::create(&self.path).unwrap();
        file.write_all(text).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::new(seconds, nanos))
            .unwrap();
    }

    fn value(&self, value: u64, seconds: u64, nanos: u32) {
        self.set(
            format!("{{\"{FIELD}\":{value}}}").as_bytes(),
            seconds,
            nanos,
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.home).unwrap();
    }
}

#[test]
fn absent_config_writes_pretty_json_before_the_first_refresh() {
    let f = Fixture::new();
    fs::remove_dir(Path::new(&f.path).parent().unwrap()).unwrap();
    let mut tracker = open(&f.home, |msg| panic!("{msg}"));
    assert_eq!(tracker.multiplier(), 100);
    assert_eq!(fs::read_to_string(&f.path).unwrap(), DEFAULT_JSON);
    let staging = format!("{}/tmp/fu_write_string_to_file_tmp", f.home);
    assert!(fs::read_dir(staging).unwrap().next().is_none());
    assert!(tracker.reload_if_changed());
    assert!(!tracker.reload_if_changed());
}

#[test]
fn modified_seconds_ignore_fraction_and_reject_out_of_range() {
    let f = Fixture::new();
    f.value(7, 1000, 1);
    let mut tracker = open(&f.home, |msg| panic!("{msg}"));
    assert_eq!(tracker.multiplier(), 7);
    f.value(9, 1000, 999_999_999);
    assert!(!tracker.reload_if_changed());
    assert_eq!(tracker.multiplier(), 7);
    let file = fs::File::open(&f.path).unwrap();
    file.set_modified(UNIX_EPOCH - Duration::from_secs(1))
        .unwrap();
    assert!(tracker.store.modified(&f.path).is_err());
    f.value(1, u32::MAX.into(), 999_999_999);
    assert_eq!(
        tracker
            .store
            .modified(&f.path)
            .unwrap()
            .and_utc()
            .timestamp(),
        i64::from(u32::MAX)
    );
    f.value(2, 1u64 << 32, 0);
    assert!(tracker.store.modified(&f.path).is_err());
}

#[test]
fn json_accepts_one_element_sequence_or_struct_and_checks_integer_range() {
    let f = Fixture::new();
    for (text, expected) in [
        ("[18446744073709551615]", u64::MAX),
        ("{\"ignored\":[1,2],\"bucket_limit_mult_threshold\":0}", 0),
        ("{\"bucket_limit_mult_threshol\\u0064\":42}", 42),
    ] {
        f.set(text.as_bytes(), 44, 0);
        assert_eq!(
            read_config(&f.path).unwrap().bucket_limit_mult_threshold,
            expected
        );
    }
    for s in [
        "{}",
        "[]",
        "[1,2]",
        "[1] true",
        "[1.0]",
        "[-1]",
        "[18446744073709551616]",
        "{\"bucket_limit_mult_threshold\":1,\"bucket_limit_mult_threshold\":2}",
    ] {
        f.set(s.as_bytes(), 45, 0);
        let err = read_config(&f.path).unwrap_err().to_string();
        assert!(
            err.starts_with(&format!("serde_json::from_str: {}: ", f.path)),
            "{s}: {err}"
        );
    }
    f.set(&[0xff], 46, 0);
    let err = read_config(&f.path).unwrap_err().to_string();
    assert!(err.starts_with(&format!("read_to_string: {}: ", f.path)));
    fs::remove_file(&f.path).unwrap();
    assert_eq!(
        read_config(&f.path).unwrap_err().to_string(),
        format!("missing file: {}", f.path)
    );
}

#[test]
fn failed_read_retries_same_whole_second_and_drops_the_error() {
    let f = Fixture::new();
    f.set(b"{}", 101, 1);
    let reports = RefCell::new(Vec::new());
    let mut tracker = open(&f.home, |msg| reports.borrow_mut().push(msg.to_string()));
    assert!(
        tracker
            .last_error()
            .unwrap()
            .to_string()
            .contains("missing field `bucket_limit_mult_threshold`")
    );
    assert_eq!(tracker.multiplier(), 100);
    assert_eq!(reports.borrow().len(), 2);
    f.value(4, 101, 1);
    assert!(tracker.reload_if_changed());
    assert!(tracker.last_error().is_none());
    assert_eq!(tracker.multiplier(), 4);
    assert_eq!(reports.borrow().len(), 2);
}

#[test]
fn reset_reloads_a_symlink_and_keeps_the_float_alert_independent() {
    let f = Fixture::new();
    f.value(100, 1000, 0);
    let real = format!("{}/data", f.home);
    fs::rename(&f.path, &real).unwrap();
    symlink(&real, &f.path).unwrap();
    let tracker = open(&f.home, |msg| panic!("{msg}"));
    assert_eq!(tracker.multiplier(), 100);
    f.value(3, 1001, 0);
    let mut buckets = RateBuckets::<IpAddr, _>::new(
        "ip".into(),
        NonZeroU64::MIN,
        |_| false,
        Some(crate::rate_limiter::AlertConfig::default()),
        Some(tracker),
        None,
    );
    let key = "192.0.2.3".parse().unwrap();
    // Until the guard actually crosses its initial bucket no refresh runs.
    let initial = 0x757b12c00;
    assert!(buckets.exceeds(key, 31, 10, initial));
    assert_eq!(buckets.multiplier_limit(&key), None);
    assert!(buckets.exceeds(key, 30, 10, initial + 1_000));
    assert_eq!(buckets.alert_limit(&key), Some(10));
    assert_eq!(buckets.multiplier_limit(&key), None);
    assert!(buckets.exceeds(key, 1, 10, initial + 1_001));
    assert_eq!(buckets.multiplier_limit(&key), Some(10));
    assert_eq!(buckets.usage(&key).unwrap().requests, 2);
}

#[test]
fn blocked_parent_panics_before_creating_a_staging_file() {
    let f = Fixture::new();
    let parent = Path::new(&f.path).parent().unwrap();
    fs::remove_dir(parent).unwrap();
    fs::write(parent, b"existing").unwrap();
    assert!(std::panic::catch_unwind(|| open(&f.home, |_| {})).is_err());
    assert_eq!(fs::read(parent).unwrap(), b"existing");
    assert!(!Path::new(&f.home).join("tmp").exists());
}

#[test]
fn missing_file_error_obeys_the_byte_limit_before_it_is_stored() {
    let prefix = "missing file: ";
    let path = "a".repeat(9_999 - prefix.len());
    let err = read_config(&format!("{path}é")).unwrap_err();
    assert_eq!(err.to_string(), format!("{prefix}{path}[...]"));
}

#[test]
fn savep_selects_a_named_map_only_for_the_final_extension() {
    let f = Fixture::new();
    let cfg = AlertConfig {
        bucket_limit_mult_threshold: 100,
    };
    for name in [
        "limit.RmP",
        "limit.rmp",
        "limit.rmp.json",
        ".rmp",
        "limit.rmp.",
    ] {
        let path = format!("{}/new/{name}", f.home);
        let mut staged = false;
        let err = savep(&cfg, &path, |bytes, dest| {
            assert_eq!(dest, path);
            assert!(Path::new(dest).parent().unwrap().is_dir());
            if matches!(name, "limit.RmP" | "limit.rmp") {
                // fixmap(1), fixstr(27), field name, positive fixint(100).
                assert_eq!(bytes, b"\x81\xbbbucket_limit_mult_threshold\x64");
            } else {
                assert_eq!(bytes, DEFAULT_JSON.as_bytes());
            }
            staged = true;
            Err(anyhow!("stage failure"))
        })
        .expect_err("staging error must propagate");
        assert_eq!(err.to_string(), "stage failure");
        assert!(staged);
    }
}

#[test]
fn savep_skips_null_and_reports_both_codec_failures_before_preparation() {
    struct Invalid;
    impl Serialize for Invalid {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("bad config"))
        }
    }
    savep(&Invalid, "/dev/null", |_, _| panic!("staged")).unwrap();
    let f = Fixture::new();
    for suffix in ["json", "rmp"] {
        let path = format!("{}/missing/limit.{suffix}", f.home);
        let err = savep(&Invalid, &path, |_, _| panic!("staged")).unwrap_err();
        assert_eq!(err.to_string(), format!("savep {path}: bad config"));
        assert!(!Path::new(&path).parent().unwrap().exists());
    }
}

#[test]
fn write_config_rejects_directory_target_and_cleans_up_staging_on_failure() {
    let f = Fixture::new();
    let staging = Path::new(&f.home).join("tmp/fu_write_string_to_file_tmp");

    // 1. Existing directory at destination must return Err rather than letting
    //    `mv` silently place the staging file inside the directory.
    fs::create_dir(&f.path).unwrap();
    let err = write_config(&f.home, &f.path, DEFAULT_JSON.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("directory"), "unexpected error: {err}");
    assert!(
        fs::read_dir(&f.path).unwrap().next().is_none(),
        "directory target must remain empty"
    );
    assert!(
        !staging.exists() || fs::read_dir(&staging).unwrap().next().is_none(),
        "staging directory must not retain leaked files"
    );
    fs::remove_dir(&f.path).unwrap();

    // 2. Post-write failure (`ensure_dirs` blocked by a regular file parent)
    //    must remove the temporary staging file rather than leaking it.
    let blocker = format!("{}/blocked_parent", f.home);
    fs::write(&blocker, b"not a dir").unwrap();
    let blocked_target = format!("{blocker}/config.json");
    assert!(write_config(&f.home, &blocked_target, DEFAULT_JSON.as_bytes()).is_err());
    assert!(
        fs::read_dir(&staging).unwrap().next().is_none(),
        "failed write_config must clean up temporary staging file"
    );
}
