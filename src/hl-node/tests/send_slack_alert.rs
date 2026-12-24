//! `send-slack-alert` (node #115 command index 8, case `0x2ae5cb5`) runs as
//! a process with a temporary HOME. A Local chain leaves the critical-message
//! state unconfigured. With default tracker files the process prints nothing,
//! waits five seconds and succeeds. A fresh HOME first gets both default
//! tracker files (`[]`, writers 0x1504c10/0x1504330 through 0x15024a0).
//! A decodable ignore list is silent too, whether or not a rule matches,
//! and so is any decodable acknowledgement list (state +0x90 is not read).
//! A tracker that does not decode is reported through the re-entrant sink
//! branch on stderr, and the process still succeeds.
//! Other chains would look up the public address and are refused before
//! anything is written.
//! See RE-012-i3929-send-slack-alert and RE-012-i3929-send-slack-alert-reentrant.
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
fn undecodable_trackers_print_the_reentrant_reports_and_still_succeed() {
    // Each failed load reaches the sink 0x150b310 while crit_msg_state is
    // held: "lazy mutex: {}" (0x448a8e), then the counted drop line
    // (0x448b05/0x448b64) for counts 1 and 2. No delivery, exit 0.
    let home = home("undecodable");
    let dir = home.join("hl/file_mod_time_tracker");
    let ignore = dir.join("crit_msg_ignore.json");
    let ack = dir.join("bug_alert_ack.json");
    trackers(&home, "[]", "not json");
    let (out, elapsed) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "lazy mutex: crit_msg_state\n[error] dropping alert: could not load file, using default value. \
             Error: serde_json::from_str: {}: expected ident at line 1 column 2 n_occurrences=1\n",
            ack.display()
        )
    );
    assert_eq!(fs::read(&ack).unwrap(), b"not json");

    trackers(&home, r#"[{"until":"2030-02-30T00:00:00","required_matches":["disk"]}]"#, "[]");
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let error = format!("serde_json::from_str: {}: input is out of range at line 1 column 31", ignore.display());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "lazy mutex: crit_msg_state\n[error] dropping alert: could not load file, using default value. \
             Error: {error} n_occurrences=1\nlazy mutex: crit_msg_state\n[error] dropping alert: Last load \
             of FileModTimeTracker failed: {error} n_occurrences=2\n"
        )
    );

    // Three reports: the third count is not a power of two.
    fs::write(&ignore, b"[\xff]").unwrap();
    fs::write(&ack, "{}").unwrap();
    let (out, _) = run(&home, "Local");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let err = String::from_utf8(out.stderr).unwrap();
    let lines: Vec<_> = err.lines().collect();
    assert_eq!(lines.len(), 5, "{err}");
    assert_eq!([lines[0], lines[2], lines[4]], ["lazy mutex: crit_msg_state"; 3]);
    assert!(lines[1].ends_with(": stream did not contain valid UTF-8 n_occurrences=1"), "{err}");
    assert!(lines[3].ends_with(" n_occurrences=2"), "{err}");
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

/// An unwritable `cham_dir`: the writer's inlined `ensure_dirs` of
/// `file_mod_time_tracker` fails before anything is staged (error 0x1500b90),
/// and the unwrap at the initializer's Location `crit_msg.rs:766:13` panics
/// through the std default hook. `lang_start_internal` exits 101 and the
/// five-second sleep is never reached. A backtrace setting is refused (exit 4)
/// because backtrace output is not reconstructed.
/// See RE-012-i3929-send-slack-alert-default-write-panic.
#[cfg(unix)]
#[test]
fn an_unwritable_cham_dir_panics_at_the_ignore_tracker_line_and_exits_101() {
    use std::os::unix::fs::PermissionsExt;
    let home = home("panic");
    let hl = home.join("hl");
    fs::set_permissions(&hl, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::create_dir(hl.join("probe")).is_ok() {
        // Permission bits do not bind this user (root); nothing to observe.
        fs::set_permissions(&hl, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&home).unwrap();
        return;
    }
    let spawn = |backtrace: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        command
            .args(["--chain", "Local", "send-slack-alert", "disk full"])
            .env("HOME", &home)
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(value) = backtrace {
            command.env("RUST_BACKTRACE", value);
        }
        let start = Instant::now();
        let child = command.spawn().unwrap();
        let pid = child.id();
        (pid, child.wait_with_output().unwrap(), start.elapsed())
    };
    for value in [None, Some("0")] {
        let (pid, out, elapsed) = spawn(value);
        assert_eq!(out.status.code(), Some(101), "{out:?}");
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
        assert!(out.stdout.is_empty());
        let dir = hl.join("file_mod_time_tracker");
        let want = format!(
            "\nthread 'main' ({pid}) panicked at base/src/crit_msg.rs:766:13:\n\
             called `Result::unwrap()` on an `Err` value: ensure_dirs {}: Permission denied (os error 13)\n\
             note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
            dir.display()
        );
        assert_eq!(String::from_utf8_lossy(&out.stderr), want);
    }
    let (_, out, _) = spawn(Some("1"));
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("backtrace output is not reconstructed"), "{out:?}");
    // Nothing was staged, not even at the /tmp fallback of 0x1502f90.
    let fallback = Path::new("/tmp").join(home.strip_prefix("/").unwrap()).join("hl/tmp");
    assert!(!fallback.exists(), "{}", fallback.display());
    fs::set_permissions(&hl, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(listing(&home).iter().all(|p| p == &hl), "{:?}", listing(&home));
    fs::remove_dir_all(&home).unwrap();
}

/// A failed publishing `mv`: 0x1535fd0 runs `/bin/sh -c "(mv {staged}
/// {tracker}) > /dev/null 2>&1"` (0x44e478) and turns the nonzero status
/// (127 when `mv` is not on `PATH`) into `Shell::wait_inner failed, cmd: {}`
/// (0x4345c9). The ignore tracker's unwrap at `crit_msg.rs:766:13` panics,
/// the staged `[]` stays below `{cham_dir}/tmp/` and the process exits 101.
/// See RE-012-i3929-send-slack-alert-move-failure.
#[test]
fn a_failed_publishing_move_panics_with_the_wrapped_shell_command() {
    let home = home("mvfail");
    let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    command
        .args(["--chain", "Local", "send-slack-alert", "disk full"])
        .env("HOME", &home)
        .env("PATH", home.join("no-such-bin"))
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let start = Instant::now();
    let child = command.spawn().unwrap();
    let pid = child.id();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(101), "{out:?}");
    assert!(start.elapsed() < Duration::from_secs(4));
    assert!(out.stdout.is_empty());
    let hl = home.join("hl");
    let staging = hl.join("tmp/fu_write_string_to_file_tmp");
    let staged: Vec<PathBuf> = fs::read_dir(&staging).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(staged.len(), 1, "{staged:?}");
    assert_eq!(fs::read(&staged[0]).unwrap(), b"[]");
    let tracker = hl.join("file_mod_time_tracker/crit_msg_ignore.json");
    assert!(!tracker.exists());
    assert!(!hl.join("file_mod_time_tracker/bug_alert_ack.json").exists());
    assert!(hl.join("tmp/shell_rs_out").is_dir());
    let want = format!(
        "\nthread 'main' ({pid}) panicked at base/src/crit_msg.rs:766:13:\n\
         called `Result::unwrap()` on an `Err` value: Shell::wait_inner failed, cmd: (mv {} {}) > /dev/null 2>&1\n\
         note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
        staged[0].display(),
        tracker.display()
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), want);
    fs::remove_dir_all(&home).unwrap();
}

/// A `HOME` with a space: the renderer 0x15b0450 quotes both paths with
/// shlex 1.3.0 (quoter 0x5c67050) before 0x1535fd0 wraps them, so the
/// panic names the single-quoted command. See
/// RE-012-i3929-send-slack-alert-shlex-quoting.
#[test]
fn a_failed_move_below_a_quoted_home_names_the_quoted_command() {
    let home = home("quoted home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    command
        .args(["--chain", "Local", "send-slack-alert", "disk full"])
        .env("HOME", &home)
        .env("PATH", home.join("no-such-bin"))
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = command.spawn().unwrap();
    let pid = child.id();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(101), "{out:?}");
    assert!(out.stdout.is_empty());
    let hl = home.join("hl");
    let staged: Vec<PathBuf> = fs::read_dir(hl.join("tmp/fu_write_string_to_file_tmp"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(staged.len(), 1, "{staged:?}");
    assert_eq!(fs::read(&staged[0]).unwrap(), b"[]");
    let tracker = hl.join("file_mod_time_tracker/crit_msg_ignore.json");
    assert!(!tracker.exists());
    let want = format!(
        "\nthread 'main' ({pid}) panicked at base/src/crit_msg.rs:766:13:\n\
         called `Result::unwrap()` on an `Err` value: Shell::wait_inner failed, cmd: (mv '{}' '{}') > /dev/null 2>&1\n\
         note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
        staged[0].display(),
        tracker.display()
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), want);
    fs::remove_dir_all(&home).unwrap();
}

/// With `mv` available, the same quoted HOME publishes both trackers
/// through `/bin/sh` and the Local run exits 0.
#[test]
fn a_quoted_home_publishes_the_default_trackers() {
    let home = home("quoted ok");
    let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .args(["--chain", "Local", "send-slack-alert", "disk full"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let dir = home.join("hl/file_mod_time_tracker");
    assert_eq!(fs::read(dir.join("crit_msg_ignore.json")).unwrap(), b"[]");
    assert_eq!(fs::read(dir.join("bug_alert_ack.json")).unwrap(), b"[]");
    fs::remove_dir_all(&home).unwrap();
}
