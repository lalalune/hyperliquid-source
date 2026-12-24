//! `send-slack-alert` (node #115 command index 8, case `0x2ae5cb5`) runs as
//! a process with a temporary HOME. A Local chain leaves the critical-message
//! state unconfigured. With default tracker files the process prints nothing,
//! waits five seconds and succeeds. A fresh HOME first gets both default
//! tracker files (`[]`, writers 0x1504c10/0x1504330 through 0x15024a0).
//! A decodable ignore list is silent too, whether or not a rule matches,
//! and so is any decodable acknowledgement list (state +0x90 is not read).
//! Other chains would look up the public address and are refused before
//! anything is written.
//! See RE-012-i3929-send-slack-alert.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hl-node-slack-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("hl")).unwrap();
    dir
}

fn trackers(home: &Path, ignore: &str, ack: &str) {
    let dir = home.join("hl/file_mod_time_tracker");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("crit_msg_ignore.json"), ignore).unwrap();
    fs::write(dir.join("bug_alert_ack.json"), ack).unwrap();
}

fn run(home: &Path, chain: &str) -> (Output, Duration) {
    let start = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .args(["--chain", chain, "send-slack-alert", "disk full"])
        .env("HOME", home)
        .output()
        .unwrap();
    (out, start.elapsed())
}

fn listing(home: &Path) -> Vec<PathBuf> {
    let mut seen = Vec::new();
    let mut stack = vec![home.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            seen.push(path);
        }
    }
    seen.sort();
    seen
}

#[test]
fn local_with_default_trackers_is_silent_for_five_seconds() {
    let home = home("local");
    trackers(&home, "[]", "[]");
    let before = listing(&home);
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(listing(&home), before);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn configured_chains_are_refused_at_once() {
    for chain in ["Sandbox", "Testnet", "Mainnet"] {
        let home = home(chain);
        trackers(&home, "[]", "[]");
        let (out, elapsed) = run(&home, chain);
        assert_eq!(out.status.code(), Some(4), "{out:?}");
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.contains("0x1562670") && err.contains(chain), "{err}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn a_fresh_home_gets_both_default_trackers_and_stays_silent() {
    let home = home("fresh");
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    let dir = home.join("hl/file_mod_time_tracker");
    assert_eq!(fs::read(dir.join("crit_msg_ignore.json")).unwrap(), b"[]");
    assert_eq!(fs::read(dir.join("bug_alert_ack.json")).unwrap(), b"[]");
    // Staged files are moved away; only the staging directories remain.
    let staged = home.join("hl/tmp/fu_write_string_to_file_tmp");
    assert!(staged.is_dir() && fs::read_dir(&staged).unwrap().next().is_none());
    // A second run reads the written defaults and writes nothing.
    let before = listing(&home);
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(listing(&home), before);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_directory_in_place_of_a_tracker_is_not_a_regular_file() {
    let home = home("dir");
    let dir = home.join("hl/file_mod_time_tracker");
    fs::create_dir_all(dir.join("bug_alert_ack.json")).unwrap();
    fs::write(dir.join("crit_msg_ignore.json"), "[]").unwrap();
    let (out, _) = run(&home, "Local");
    // `mv` publishes into the directory, as 0x1502da0 hands it the path.
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(dir.join("bug_alert_ack.json").is_dir());
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_matching_ignore_rule_is_as_silent_as_a_miss() {
    // 0x1507f10 matches; 0x150a399 -> 0x15550f0 ends at 0x150a8f1 (i64::MIN).
    let home = home("ignored");
    for rule in ["disk full", "no such text"] {
        trackers(&home, &format!(r#"[{{"until":"9999-12-31T23:59:59","required_matches":["{rule}"]}}]"#), "[]");
        let (out, elapsed) = run(&home, "Local");
        assert_eq!(out.status.code(), Some(0), "{rule}: {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{rule}: {out:?}");
        assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    }
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn undecodable_or_non_default_trackers_are_refused() {
    let home = home("nondefault");
    trackers(&home, r#"[{"until":"2030-02-30T00:00:00","required_matches":["disk"]}]"#, "[]");
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("crit_msg_ignore.json does not decode as CritMsgIgnores"));
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

    trackers(&home, "[]", "not json");
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("bug_alert_ack.json does not decode as BugAlertAcks"));
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn local_with_decodable_acknowledgements_is_silent() {
    let home = home("acks");
    let acks = r#"[{"code_location":"crit_msg.rs:1:1","last_seen_before":"9999-12-31T23:59:59"},["b.rs:2:3","2001-01-01T00:00:00"]]"#;
    trackers(&home, "[]", acks);
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    let dir = home.join("hl/file_mod_time_tracker");
    assert_eq!(fs::read_to_string(dir.join("bug_alert_ack.json")).unwrap(), acks);
    fs::remove_dir_all(home).unwrap();
}
