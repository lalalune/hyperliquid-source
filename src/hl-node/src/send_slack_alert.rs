//! #115 `send-slack-alert` (executor FDE 0x2ae41e0, case 0x2ae5cb5).
//!
//! The case passes `LimitedDisplay(format_args!("testing alert: {msg}"))`
//! (template 0x44e6fa, adapter 0x2600610, Location `hl_node.rs:242:13`) to
//! the critical-message sink 0x150b310 with zeroed options. It then awaits
//! `sleep(Duration::from_secs_f64(5.0))` (0x2ae5d67) and completes.
//!
//! Before any command is dispatched, the executor calls the crit-msg
//! configure body 0x150ad00 with the chain byte and role `"hl-node"`
//! (0x2ae4574..0x2ae4580). For Sandbox, Testnet and Mainnet, configure runs the
//! public address lookup 0x1562670 (`ifconfig.me`, `api.ipify.org`,
//! `icanhazip.com`) and sets the configured flag at state +0x190. Local
//! returns without writing, so the state keeps the 0x150c020 defaults:
//! label `N/A (non-production)`, flags +0x190/+0x191 clear, no Slack fields.
//!
//! With zeroed options the sink goes straight to the worker 0x154bec0
//! (0x150b47e -> 0x150b72c). For a first message the handler 0x1509b70
//! admits it at the 300-second gate. When no ignore rule matches and
//! +0x191 is clear, an unconfigured state takes 0x150a8de -> 0x150a8f1. That
//! path stores the `i64::MIN` sentinel, prints nothing and spawns no
//! delivery thread. The sink returns on that sentinel (0x150b82f).
//!
//! The lazy state initializer loads two trackers before this
//! (`crit_msg.rs:766/767`). A tracker path that is not a regular file gets
//! the empty default, written by 0x1504c10 (`CritMsgIgnores`) or 0x1504330
//! (`BugAlertAcks`): see [`default_tracker_bytes`]. The bytes go to
//! `write_bytes_to_file` 0x15024a0, and a failure there is unwrapped at the
//! caller Location (`0x1680c30`). A non-empty ignore list (0x1507f10 ->
//! 0x15550f0), a load failure reported while the state lock is held and that
//! panic are not reconstructed. Those cases are refused, not approximated.
//! See research/work-items/RE-012-i3929-send-slack-alert.
use global_constants::ChainName;
use node115_base::limited_display::LimitedDisplay;
use std::{fmt, io, path::Path, time::Duration};

/// `movabs rax, 0x4014000000000000` (5.0) at 0x2ae5d67.
pub const SETTLE: Duration = Duration::from_secs(5);

/// The 20-byte default label copied from 0x465b7c by 0x150c020.
pub const DEFAULT_LABEL: &str = "N/A (non-production)";

/// Tracker names promoted at 0x63fbf80 and 0x63fbf70, in initialization order.
pub const TRACKERS: [&str; 2] = ["crit_msg_ignore", "bug_alert_ack"];

/// Value names at 0x4659d7 (len 14) and 0x4659cb (len 12), passed by the
/// two writers to their MessagePack serializers 0x1599dc0 and 0x159a170.
pub const VALUE_NAMES: [&str; 2] = ["CritMsgIgnores", "BugAlertAcks"];

/// The bytes the writers 0x1504c10 and 0x1504330 hand to 0x15024a0 for the
/// empty default (`Vec` 0, 8, 0), or `None` when nothing is written.
///
/// - A 9-byte `/dev/null` (`movabs 0x6c756e2f7665642f` and `0x6c`) returns
///   Ok without serializing.
/// - The extension is `Path::extension` (inlined `Components::next_back`,
///   `..` test and last-dot split) compared case-insensitively with `rmp`
///   (0x4659e5, 0x159fca0). Then the value is MessagePack: an empty array
///   is the one byte 0x90.
/// - Otherwise it is serde_json pretty output with the 2-byte indent
///   0x465863 into a 0x80-byte buffer: `[]` for an empty list, with no
///   trailing newline.
pub fn default_tracker_bytes(path: &str) -> Option<&'static [u8]> {
    if path == "/dev/null" {
        return None;
    }
    let rmp = Path::new(path)
        .extension()
        .is_some_and(|ext| ext.as_encoded_bytes().eq_ignore_ascii_case(b"rmp"));
    Some(if rmp { &[0x90] } else { b"[]" })
}

/// The text the case hands to the sink.
pub fn alert_message(msg: &str) -> String {
    format!("{}", LimitedDisplay(format_args!("testing alert: {msg}")))
}

/// The two handler strings: `"{}label={}: {}"` (0x4399ba, with an empty
/// first argument at 0x1509dca) and then `"{}{} {}"` (0x431560, with an empty
/// literal, the date/time and the first string). The second one is what
/// ignore rules are matched against.
pub fn handler_text(time: impl fmt::Display, label: &str, message: &str) -> (String, String) {
    let first = format!("label={label}: {message}");
    let full = format!("{time} {first}");
    (first, full)
}

/// Template 0x43ec01: cham_dir, an empty str, `/file_mod_time_tracker/`,
/// name and `.json`.
pub fn tracker_path(cham_dir: &str, name: &str) -> String {
    format!("{cham_dir}/file_mod_time_tracker/{name}.json")
}

/// What #115 does, as far as it is established.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// No output and no delivery. Sleep for [`SETTLE`], then succeed.
    Silent,
    /// The path depends on unreconstructed or unauthorized behavior.
    Refused(String),
}

/// Decide from the chain and the two tracker files. `read` returns the file
/// bytes when the path is a regular file (0x1500d20), otherwise `None`.
/// In that case `write` publishes the default through 0x15024a0, in
/// initializer order, and the tracker holds the default without rereading.
pub fn plan(
    chain: ChainName,
    cham_dir: &str,
    mut read: impl FnMut(&str) -> Option<Vec<u8>>,
    mut write: impl FnMut(&str, &[u8]) -> io::Result<()>,
) -> Plan {
    if chain != ChainName::Local {
        return Plan::Refused(format!(
            "send-slack-alert: --chain {chain:?} configures crit_msg_state through the public address \
             lookup 0x1562670 and enables Slack delivery; live networking is disabled offline"
        ));
    }
    for name in TRACKERS {
        let path = tracker_path(cham_dir, name);
        let Some(bytes) = read(&path) else {
            if let Some(default) = default_tracker_bytes(&path) {
                if let Err(error) = write(&path, default) {
                    return Plan::Refused(format!(
                        "send-slack-alert: writing the default {path} failed ({error}); #115 unwraps \
                         this at crit_msg.rs:766/767 and the panic path is not reconstructed"
                    ));
                }
            }
            continue;
        };
        if !is_empty_json_list(&bytes) {
            return Plan::Refused(format!(
                "send-slack-alert: {path} is not an empty list; non-empty or undecodable tracker \
                 values take unreconstructed paths"
            ));
        }
    }
    Plan::Silent
}

/// Only an empty JSON array is accepted. That is the default value of both
/// trackers, and with no ignore rule the handler cannot match.
fn is_empty_json_list(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Vec<serde_json::Value>>(bytes).is_ok_and(|list| list.is_empty())
}

/// Read a tracker file the way the loader gates it: regular files only.
pub fn read_regular(path: &str) -> Option<Vec<u8>> {
    if !node115_base::daily_liner::is_file(path) {
        return None;
    }
    std::fs::read(path).ok()
}

/// The whole case. `sleep` is called once on the silent path.
pub fn run(
    chain: ChainName,
    cham_dir: &str,
    msg: &str,
    read: impl FnMut(&str) -> Option<Vec<u8>>,
    write: impl FnMut(&str, &[u8]) -> io::Result<()>,
    sleep: impl FnOnce(Duration),
) -> Result<(), String> {
    let _message = alert_message(msg);
    match plan(chain, cham_dir, read, write) {
        Plan::Silent => {
            sleep(SETTLE);
            Ok(())
        }
        Plan::Refused(reason) => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, collections::HashMap};

    fn no_write(path: &str, _: &[u8]) -> io::Result<()> {
        panic!("unexpected write of {path}")
    }

    fn files(entries: &[(&str, &str)]) -> HashMap<String, Vec<u8>> {
        entries
            .iter()
            .map(|(name, body)| (tracker_path("/c", name), body.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn local_with_default_trackers_is_silent_and_sleeps_five_seconds() {
        let map = files(&[("crit_msg_ignore", "[]"), ("bug_alert_ack", " [\n] ")]);
        let slept = Cell::new(None);
        let result = run(ChainName::Local, "/c", "x", |p| map.get(p).cloned(), no_write, |d| slept.set(Some(d)));
        assert_eq!(result, Ok(()));
        assert_eq!(slept.get(), Some(Duration::from_secs_f64(5.0)));
    }

    #[test]
    fn configured_chains_are_refused_before_reading() {
        for chain in [ChainName::Sandbox, ChainName::Testnet, ChainName::Mainnet] {
            let reads = Cell::new(0);
            let outcome = plan(chain, "/c", |_| {
                reads.set(reads.get() + 1);
                Some(b"[]".to_vec())
            }, no_write);
            assert!(matches!(outcome, Plan::Refused(ref r) if r.contains("0x1562670")), "{chain:?}");
            assert_eq!(reads.get(), 0);
        }
    }

    #[test]
    fn non_default_trackers_are_refused_without_sleeping() {
        let cases: [&[(&str, &str)]; 3] = [
            &[("crit_msg_ignore", r#"[{"until":"x","required_matches":[]}]"#), ("bug_alert_ack", "[]")],
            &[("crit_msg_ignore", "[]"), ("bug_alert_ack", "{")],
            &[("crit_msg_ignore", "{}"), ("bug_alert_ack", "[]")],
        ];
        for entries in cases {
            let map = files(entries);
            let slept = Cell::new(false);
            let result = run(ChainName::Local, "/c", "x", |p| map.get(p).cloned(), no_write, |_| slept.set(true));
            assert!(result.is_err(), "{entries:?}");
            assert!(!slept.get());
        }
    }

    #[test]
    fn missing_trackers_get_the_default_in_initializer_order_then_stay_silent() {
        for entries in [&[][..], &[("crit_msg_ignore", "[]")][..], &[("bug_alert_ack", "[]")][..]] {
            let map = files(entries);
            let written = std::cell::RefCell::new(Vec::new());
            let slept = Cell::new(false);
            let result = run(
                ChainName::Local,
                "/c",
                "x",
                |p| map.get(p).cloned(),
                |p, b| {
                    written.borrow_mut().push((p.to_string(), b.to_vec()));
                    Ok(())
                },
                |_| slept.set(true),
            );
            assert_eq!(result, Ok(()), "{entries:?}");
            assert!(slept.get());
            let want: Vec<_> = TRACKERS
                .iter()
                .filter(|name| !entries.iter().any(|(e, _)| e == *name))
                .map(|name| (tracker_path("/c", name), b"[]".to_vec()))
                .collect();
            assert_eq!(*written.borrow(), want);
        }
    }

    #[test]
    fn a_failed_default_write_is_refused_and_stops_the_initializer() {
        let writes = Cell::new(0);
        let slept = Cell::new(false);
        let result = run(
            ChainName::Local,
            "/c",
            "x",
            |_| None,
            |_, _| {
                writes.set(writes.get() + 1);
                Err(io::Error::other("read-only"))
            },
            |_| slept.set(true),
        );
        let err = result.unwrap_err();
        assert!(err.contains("crit_msg_ignore.json") && err.contains("read-only"), "{err}");
        assert_eq!(writes.get(), 1);
        assert!(!slept.get());
    }

    #[test]
    fn default_bytes_follow_the_writer_branches() {
        assert_eq!(default_tracker_bytes("/dev/null"), None);
        assert_eq!(default_tracker_bytes("/c/a.json"), Some(&b"[]"[..]));
        assert_eq!(default_tracker_bytes("/c/a.rmp"), Some(&[0x90][..]));
        assert_eq!(default_tracker_bytes("/c/a.RmP"), Some(&[0x90][..]));
        // No extension, dot files, `..` and a longer suffix are all JSON.
        for path in ["/c/a", "/c/.rmp", "/c/..", "/c/a.rmpx", "/c/a.rmp/", "/dev/null/"] {
            let want: &[u8] = if path == "/c/a.rmp/" { &[0x90] } else { b"[]" };
            assert_eq!(default_tracker_bytes(path), Some(want), "{path}");
        }
        // The JSON branch is serde_json pretty output with a two-space indent.
        let mut out = Vec::with_capacity(0x80);
        let fmt = serde_json::ser::PrettyFormatter::with_indent(b"  ");
        serde::Serialize::serialize(&Vec::<u8>::new(), &mut serde_json::Serializer::with_formatter(&mut out, fmt)).unwrap();
        assert_eq!(out, b"[]");
        // The MessagePack branch: an empty sequence under either newtype name.
        assert_eq!(rmp_serde::to_vec(&Vec::<u8>::new()).unwrap(), [0x90]);
    }

    #[test]
    fn tracker_paths_follow_template_0x43ec01() {
        assert_eq!(tracker_path("/h/hl", "crit_msg_ignore"), "/h/hl/file_mod_time_tracker/crit_msg_ignore.json");
        assert_eq!(tracker_path("/h/hl", "bug_alert_ack"), "/h/hl/file_mod_time_tracker/bug_alert_ack.json");
    }

    #[test]
    fn handler_strings_follow_templates_0x4399ba_and_0x431560() {
        let message = alert_message("disk full");
        assert_eq!(message, "testing alert: disk full");
        let (first, full) = handler_text("T", DEFAULT_LABEL, &message);
        assert_eq!(first, "label=N/A (non-production): testing alert: disk full");
        assert_eq!(full, "T label=N/A (non-production): testing alert: disk full");
    }

    #[test]
    fn long_messages_are_limited_to_ten_thousand_bytes() {
        let message = alert_message(&"a".repeat(20_000));
        assert!(message.starts_with("testing alert: aaa"));
        assert!(message.ends_with("[...]"));
        assert_eq!(message.len(), 10_000 + "[...]".len());
    }
}
