use base::{
    FileModTimeTracker,
    boundary::Cadence,
    crit::{BugAlertAck, BugAlertAcks, CritMsgIgnores, Ignore, is_ignored},
    u::{read_from_file, write_to_file},
};
use chrono::NaiveDateTime;
use std::fs;

fn fixture(name: &str) -> String {
    format!("{}/{}", std::env::var("FIXTURES").unwrap(), name)
}

const RULE: &str = r#"[{"until":"2026-02-03T14:15:16","required_matches":["α","disk"]}]"#;

#[test]
fn expiry_and_all_substrings() {
    let path = fixture("rules.json");
    fs::write(&path, RULE).unwrap();
    let mut rules: CritMsgIgnores = read_from_file(&path).unwrap();
    let until = rules.0[0].until;
    let before = until - chrono::Duration::nanoseconds(1);
    assert!(is_ignored(&rules.0, &before, "disk α"));
    assert!(!is_ignored(&rules.0, &until, "disk α"));
    assert!(!is_ignored(&rules.0, &before, "disk"));
    assert!(!is_ignored(&rules.0, &before, "α Disk"));
    assert!(!is_ignored(&[], &before, ""));
    rules.0.push(Ignore {
        until,
        required_matches: vec![],
    });
    assert!(is_ignored(&rules.0, &before, ""));
}

#[test]
fn named_messagepack_and_json_are_distinct() {
    let acks = BugAlertAcks(vec![BugAlertAck {
        code_location: "demo.rs:20".into(),
        last_seen_before: "2026-02-03T14:15:16".parse().unwrap(),
    }]);
    for ext in ["RmP", "json"] {
        let path = fixture(&format!("acks.{ext}"));
        write_to_file(&acks, &path).unwrap();
        let bytes = fs::read(&path).unwrap();
        if ext == "RmP" {
            assert!(bytes.starts_with(b"\x91\x82\xadcode_location"));
        } else {
            assert!(bytes.starts_with(b"[\n  {\n    \"code_location\""));
        }
        let out: BugAlertAcks = read_from_file(&path).unwrap();
        assert_eq!(out.0[0].code_location, "demo.rs:20");
        assert_eq!(out.0[0].last_seen_before, acks.0[0].last_seen_before);
        assert!(read_from_file::<CritMsgIgnores>(&path).is_err());
        fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        assert!(read_from_file::<BugAlertAcks>(&path).is_err());
    }
}

#[test]
fn failed_reload_preserves_value_and_stamp_then_retries() {
    let path = fixture("retry.json");
    let mut t = FileModTimeTracker {
        path: path.clone(),
        modified: NaiveDateTime::default(),
        value: CritMsgIgnores(vec![Ignore::default()]),
        checks: Cadence::new(0.0),
        error: None,
    };
    assert!(!t.reload_if_changed());
    assert!(t.error.is_none());
    fs::write(&path, "[").unwrap();
    assert!(!t.reload_if_changed());
    assert!(t.error.is_some());
    assert!(t.value.0[0].required_matches.is_empty());
    assert_eq!(t.modified, NaiveDateTime::default());
    fs::write(&path, RULE).unwrap();
    assert!(t.reload_if_changed());
    assert!(t.error.is_none());
    assert_eq!(t.value.0[0].required_matches, ["α", "disk"]);
    assert!(!t.reload_if_changed());
}

#[test]
fn only_absent_tracker_is_initialized() {
    use base::file_mod_time_tracker::TrackedPath;
    use std::os::unix::fs::PermissionsExt;

    let path = fixture("load.json");
    let load = || {
        FileModTimeTracker::load_or_default(
            TrackedPath {
                path: path.clone(),
                create: true,
            },
            CritMsgIgnores::default,
        )
    };
    assert!(load().error.is_none());
    assert_eq!(fs::read(&path).unwrap(), b"[]");
    fs::write(&path, b"bad data").unwrap();
    assert!(load().error.is_some());
    assert_eq!(fs::read(&path).unwrap(), b"bad data");
    fs::write(&path, RULE).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o200)).unwrap();
    // A privileged process may still read a write-only file.
    let readable = fs::read(&path).is_ok();
    let tracker = load();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(tracker.error.is_none(), readable);
    assert_eq!(tracker.value.0.len(), usize::from(readable));
    assert_eq!(fs::read_to_string(&path).unwrap(), RULE);
    assert_eq!(load().value.0.len(), 1);
}
