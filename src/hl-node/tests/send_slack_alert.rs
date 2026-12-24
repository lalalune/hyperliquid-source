//! `send-slack-alert` (node #115 command index 8, case `0x2ae5cb5`) runs as
//! a process with a temporary HOME. A Local chain leaves the critical-message
//! state unconfigured. With default tracker files the process prints nothing,
//! waits five seconds and succeeds. Other chains would look up the public
//! address, and missing trackers would be written by an unreconstructed
//! writer. Both are refused before anything is written.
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
fn missing_or_non_default_trackers_are_refused_without_writing() {
    let home = home("missing");
    let before = listing(&home);
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("crit_msg_ignore.json is not a regular file"));
    assert_eq!(listing(&home), before);

    trackers(&home, r#"[{"until":"2030-01-01T00:00:00","required_matches":["disk"]}]"#, "[]");
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("crit_msg_ignore.json is not an empty list"));
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");

    trackers(&home, "[]", "not json");
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("bug_alert_ack.json is not an empty list"));
    fs::remove_dir_all(home).unwrap();
}
