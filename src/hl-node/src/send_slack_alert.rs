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
//! caller Location (`0x1680c30`). That panic is not reconstructed.
//!
//! A decodable `crit_msg_ignore` list leaves the tracker error word +0x78
//! zero, so the handler skips the nested "Last load of FileModTimeTracker
//! failed" report (0x1509eb0) and calls the matcher 0x1507f10 (0x1509f76).
//! A match (`dl != 0`) goes 0x150a1b8 -> 0x150a399 -> entry 0x15550f0. Both the
//! occupied (0x150a3e2/0x150a8d5) and the inserted (0x150a7a0) records end at
//! 0x150a8f1 with `i64::MIN`, the same silent result as a miss. An
//! undecodable list sets +0x78 and takes that report while the state lock
//! is held. The report is not reconstructed and is refused, but only after
//! both trackers are loaded, because a failed read stores its fallback
//! (8, 0) and the initializer goes on.
//!
//! The `bug_alert_ack` loader 0x1549e20 fills state +0x90..+0xf0. A decodable
//! list is stored with the error word clear and no report. The lock holder
//! 0x1544990, the handler, the sink and the worker never address that
//! range, so any decodable acknowledgement list is silent too. A failed
//! read goes to 0x154a077, which sends "could not load file, using default
//! value. Error: {}" (0x43dc01) through the sink 0x150b310. That report
//! is not reconstructed and is refused. See
//! research/work-items/RE-012-i3929-send-slack-alert,
//! RE-012-i3929-send-slack-alert-ignores and RE-012-i3929-send-slack-alert-acks.
use global_constants::ChainName;
use node115_base::limited_display::LimitedDisplay;
use chrono::NaiveDateTime;
use serde::{Deserialize, Deserializer, de::Error as _};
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
    let mut refused = None;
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
        let reason = if name == TRACKERS[0] {
            decode_ignores(&bytes).err().map(|error| {
                format!(
                    "send-slack-alert: {path} does not decode as CritMsgIgnores ({error}); #115 keeps \
                     the fallback and reports the load failure while the state lock is held \
                     (0x1509eb0), which is not reconstructed"
                )
            })
        } else {
            // A decoded list is stored at state +0x90 (tracker +0x18, error
            // word +0x48 cleared) and is not read again on this path. Neither
            // the lock holder 0x1544990, the handler 0x1509b70, the sink 0x150b310
            // nor the worker 0x154bec0 addresses state +0x90..+0xf0.
            decode_acks(&bytes).err().map(|error| {
                format!(
                    "send-slack-alert: {path} does not decode as BugAlertAcks ({error}); #115 \
                     keeps the fallback and reports \"could not load file, using default value\" \
                     (0x43dc01) through the sink 0x150b310 during initialization, which is not \
                     reconstructed"
                )
            })
        };
        refused = refused.or(reason);
    }
    match refused {
        Some(reason) => Plan::Refused(reason),
        None => Plan::Silent,
    }
}

/// One rule of the `crit_msg_ignore` tracker: the `Ignore` record (name
/// 0x465af8, fields `until` 0x465afe and `required_matches` 0x451ee0 through
/// the table 0x63fc178). The derive accepts the map and the two-element
/// sequence forms, skips unknown keys, and rejects missing or duplicate
/// fields, as the visitors 0x151af40/0x1597f10 do.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Ignore {
    #[serde(deserialize_with = "until")]
    pub until: NaiveDateTime,
    pub required_matches: Vec<String>,
}

/// `CritMsgIgnores(Vec<Ignore>)`, the name passed by read_typed 0x15039e0.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CritMsgIgnores(pub Vec<Ignore>);

/// 0x15961f0 requires a JSON string, and 0x15711c0 parses it with the 18
/// chrono 0.4.38 `NaiveDateTime::from_str` items at 0x6405668.
fn until<'de, D: Deserializer<'de>>(reader: D) -> Result<NaiveDateTime, D::Error> {
    let text = String::deserialize(reader)?;
    text.parse().map_err(D::Error::custom)
}

/// The text branch of read_typed 0x15039e0 (tracker paths end in `.json`):
/// UTF-8 first, then serde_json `from_str` with its trailing-input check.
pub fn decode_ignores(bytes: &[u8]) -> Result<CritMsgIgnores, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    serde_json::from_str(text).map_err(|error| error.to_string())
}

impl CritMsgIgnores {
    /// The matcher 0x1507f10: a rule applies while `now < until` (packed
    /// date signed, then seconds and fraction unsigned) and every required
    /// fragment is contained in `text`. An empty fragment always matches.
    pub fn matches(&self, now: &NaiveDateTime, text: &str) -> bool {
        self.0
            .iter()
            .any(|rule| *now < rule.until && rule.required_matches.iter().all(|part| text.contains(part.as_str())))
    }
}

/// One `bug_alert_ack` record: `BugAlertAck` (name 0x465b03, visitor
/// 0x151b190, keys `code_location` 0x465b0e and `last_seen_before` 0x456640
/// through the pair table 0x63fc198). The field visitor 0x15969bb..0x1596a85
/// skips unknown keys and rejects missing or duplicate fields in both the
/// map and the sequence forms. Both forms read the string with 0x1596700
/// and the time with the timestamp reader 0x15961f0 that `until` uses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BugAlertAck {
    pub code_location: String,
    #[serde(deserialize_with = "until")]
    pub last_seen_before: NaiveDateTime,
}

/// `BugAlertAcks(Vec<BugAlertAck>)`, the name 0x4659cb passed at 0x1503943 by
/// read_typed 0x1503670. Its 40-byte elements come from the array reader 0x1595f40.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BugAlertAcks(pub Vec<BugAlertAck>);

/// The text branch of read_typed 0x1503670, the same UTF-8 and
/// serde_json `from_str` steps as [`decode_ignores`].
pub fn decode_acks(bytes: &[u8]) -> Result<BugAlertAcks, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    serde_json::from_str(text).map_err(|error| error.to_string())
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
    fn decodable_ack_lists_are_silent_and_bad_ack_records_are_refused() {
        for acks in [
            r#"[{"code_location":"crit_msg.rs:1:1","last_seen_before":"2024-02-29T00:00:00"}]"#,
            r#"[{"x":1,"last_seen_before":"+12024-03-01T23:59:59.5","code_location":""}]"#,
            r#"[["a.rs:2:3","2030-01-01T00:00:00"],{"code_l\u006fcation":"b","last_seen_before":"2001-01-01T00:00:00"}]"#,
        ] {
            let map = files(&[("crit_msg_ignore", "[]"), ("bug_alert_ack", acks)]);
            let slept = Cell::new(false);
            let result = run(ChainName::Local, "/c", "x", |p| map.get(p).cloned(), no_write, |_| slept.set(true));
            assert_eq!(result, Ok(()), "{acks}");
            assert!(slept.get());
        }
        let decoded = decode_acks(br#"[["a.rs:2:3","2030-01-01T00:00:00"]]"#).unwrap();
        assert_eq!(decoded.0[0].code_location, "a.rs:2:3");
        assert_eq!(decoded.0[0].last_seen_before, "2030-01-01T00:00:00".parse::<NaiveDateTime>().unwrap());
        for acks in [
            r#"[{"code_location":"a"}]"#,
            r#"[{"last_seen_before":"2024-01-01T00:00:00"}]"#,
            r#"[{"code_location":"a","code_location":"b","last_seen_before":"2024-01-01T00:00:00"}]"#,
            r#"[{"code_location":"a","last_seen_before":"2024-02-30T00:00:00"}]"#,
            r#"[{"code_location":"a","last_seen_before":1}]"#,
            r#"[{"code_location":1,"last_seen_before":"2024-01-01T00:00:00"}]"#,
            r#"[["a"]]"#,
            r#"[["a","2024-01-01T00:00:00","x"]]"#,
            r#"[] x"#,
            "\u{ff}",
        ] {
            assert!(decode_acks(acks.as_bytes()).is_err(), "{acks}");
            let map = files(&[("crit_msg_ignore", "[]"), ("bug_alert_ack", acks)]);
            let result = run(ChainName::Local, "/c", "x", |p| map.get(p).cloned(), no_write, |_| panic!("slept"));
            assert!(result.unwrap_err().contains("does not decode as BugAlertAcks"), "{acks}");
        }
    }

    #[test]
    fn decodable_ignore_lists_stay_silent_whether_or_not_a_rule_matches() {
        for rules in [
            r#"[{"until":"9999-12-31T23:59:59","required_matches":["testing alert:"]}]"#,
            r#"[{"required_matches":["never"],"extra":[{}],"unt\u0069l":"2024-02-29T00:00:00.000000001"}]"#,
            r#"[["2024-02-28T00:00:00",[]],["+12024-03-01T00:00:00",["label="]]]"#,
            " [ ] ",
        ] {
            let map = files(&[("crit_msg_ignore", rules), ("bug_alert_ack", "[]")]);
            let slept = Cell::new(false);
            let result = run(ChainName::Local, "/c", "x", |p| map.get(p).cloned(), no_write, |_| slept.set(true));
            assert_eq!(result, Ok(()), "{rules}");
            assert!(slept.get(), "{rules}");
        }
    }

    #[test]
    fn ignore_records_accept_map_and_sequence_forms_and_reject_bad_fields() {
        let map = r#"[{"required_matches":["b","a","a",""],"extra":[{}],"unt\u0069l":"2024-02-29T00:00:00.000000001"}]"#;
        let seq = r#"[["2024-02-29T00:00:00.000000001",["b","a","a",""]]]"#;
        assert_eq!(decode_ignores(map.as_bytes()).unwrap(), decode_ignores(seq.as_bytes()).unwrap());
        for bad in [
            r#"[{}]"#,
            r#"[{"until":"2024-01-01T00:00:00","required_Matches":[]}]"#,
            r#"[{"until":"2024-01-01T00:00:00","until":"2024-01-01T00:00:00","required_matches":[]}]"#,
            r#"[{"until":"2024-01-01T00:00:00","required_matches":[],"required_matches":[]}]"#,
            r#"[["2024-01-01T00:00:00",[],0]]"#,
            r#"[["2024-01-01T00:00:00"]]"#,
            r#"[["2024-01-01T00:00:00",[1]]]"#,
            r#"[["2024-02-30T00:00:00",[]]]"#,
            r#"[["2024-01-01 00:00:00",[]]]"#,
            r#"[[0,[]]]"#,
            r#"[] x"#,
            "{}",
        ] {
            assert!(decode_ignores(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(decode_ignores(b"[[\"2024-01-01T00:00:00\",[\"\xff\"]]]").is_err());
    }

    #[test]
    fn the_matcher_needs_a_strictly_later_cutoff_and_every_fragment() {
        let at = |text: &str| text.parse::<NaiveDateTime>().unwrap();
        let rules = decode_ignores(br#"[["2024-02-29T00:00:00.000000001",["b","a","a",""]]]"#).unwrap();
        let now = at("2024-02-29T00:00:00");
        assert!(rules.matches(&now, "ab"));
        assert!(!rules.matches(&now, "aB"));
        assert!(!rules.matches(&at("2024-02-29T00:00:00.000000001"), "ab"));
        assert!(!rules.matches(&at("2024-02-29T00:00:01"), "ab"));
        assert!(!decode_ignores(b"[]").unwrap().matches(&now, ""));
        let any = decode_ignores(br#"[["2024-02-28T00:00:00",[]],["2024-03-01T00:00:00",[]]]"#).unwrap();
        assert!(any.matches(&now, ""));
        // The searched text is the second handler string, so a prefix fragment counts.
        let (_, full) = handler_text("2024-02-28 00:00:00", DEFAULT_LABEL, &alert_message("x"));
        let label = decode_ignores(br#"[["2024-03-01T00:00:00",["label=N/A","testing alert: x"]]]"#).unwrap();
        assert!(label.matches(&now, &full));
    }

    #[test]
    fn an_undecodable_ignore_list_is_refused_after_the_ack_default_is_written() {
        let map = files(&[("crit_msg_ignore", r#"[{"until":"x","required_matches":[]}]"#)]);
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
        let err = result.unwrap_err();
        assert!(err.contains("crit_msg_ignore.json") && err.contains("0x1509eb0"), "{err}");
        assert_eq!(*written.borrow(), [(tracker_path("/c", "bug_alert_ack"), b"[]".to_vec())]);
        assert!(!slept.get());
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
