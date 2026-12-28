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
//! `write_bytes_to_file` 0x15024a0. A failure is a message-only anyhow
//! error, unwrapped through `unwrap_failed` 0x1680c30 at the Location the
//! initializer passed in: see [`unwrap_site`] and [`panic_report`].
//!
//! A decodable `crit_msg_ignore` list leaves the tracker error word +0x78
//! zero, so the handler skips the nested "Last load of FileModTimeTracker
//! failed" report (0x1509eb0) and calls the matcher 0x1507f10 (0x1509f76).
//! A match (`dl != 0`) goes 0x150a1b8 -> 0x150a399 -> entry 0x15550f0. Both the
//! occupied (0x150a3e2/0x150a8d5) and the inserted (0x150a7a0) records end at
//! 0x150a8f1 with `i64::MIN`, the same silent result as a miss. A decodable
//! `bug_alert_ack` list fills state +0x90..+0xf0, which nothing on this path
//! reads.
//!
//! A tracker that does not decode keeps the (8, 0) fallback and its anyhow
//! error. Its loader (0x154a640, 0x154a100) reports "could not load file,
//! using default value. Error: {}" through the sink, and the handler reports
//! a stored ignore error again (0x1509f58). All of these sink calls run
//! while this thread holds `crit_msg_state`, so they take the re-entrant
//! branch of [`reentrant_report`]. That branch prints to stderr and never
//! delivers anything. The case still sleeps and exits 0. See
//! research/work-items/RE-012-i3929-send-slack-alert,
//! RE-012-i3929-send-slack-alert-ignores, RE-012-i3929-send-slack-alert-acks
//! and RE-012-i3929-send-slack-alert-reentrant.
use global_constants::ChainName;
use node115_base::{limited_display::LimitedDisplay, lock_id::CodeLocation};
use node115_db::db_home::publish::rendered_words;
use chrono::NaiveDateTime;
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{fmt, io, path::Path, time::{Duration, Instant}};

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

/// The lazy name 0x465b31 (14 bytes) that `crit_msg_state` (0x64efec0)
/// holds. The sink prints it when the current thread already holds the lock.
pub const LAZY_NAME: &str = "crit_msg_state";

/// The occurrence site the sink builds at 0x150b858 for a dropped alert:
/// `base/src/crit_msg.rs` (0x43fea4, 20 bytes), line 0x60.
pub const DROP_SITE: CodeLocation = CodeLocation {
    fln: "base/src/crit_msg.rs",
    line: 96,
};

/// What #115 does, as far as it is established.
#[derive(Debug, PartialEq, Eq)]
pub enum Plan {
    /// No delivery. Write these lines to stderr in order, sleep for
    /// [`SETTLE`], then succeed. With decodable trackers there are none.
    Silent(Vec<String>),
    /// The path depends on unreconstructed or unauthorized behavior.
    Refused(String),
    /// A default write failed with a grounded anyhow message. Write `lines`
    /// (reports made before the failure) to stderr, then the panic at
    /// `location`. Nothing sleeps and the process exits 101.
    Panicked { lines: Vec<String>, location: &'static str, error: String },
}

/// Why [`run`] did not succeed.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Exit 4 with this line: the path is not reconstructed.
    Refused(String),
    /// The `unwrap` at `location` panicked on `error` (its anyhow Debug,
    /// which for a message error is the message alone).
    Panicked { location: &'static str, error: String },
}

/// The caller Locations 0x150c020 passes to the two tracker constructors
/// (`lea rsi` at 0x150c02b and 0x150c03a). Each constructor hands it on to
/// its writer and to `unwrap_failed` (0x154a7b2, 0x154a272), so the panic
/// names the initializer line, in [`TRACKERS`] order.
pub const UNWRAP_SITES: [&str; 2] = ["base/src/crit_msg.rs:766:13", "base/src/crit_msg.rs:767:13"];

/// The 43-byte message 0x467008 passed to `unwrap_failed` 0x1680c30.
pub const UNWRAP_MESSAGE: &str = "called `Result::unwrap()` on an `Err` value";

/// Whether a failed default write carries one of the writer's anyhow
/// messages. Each is built by anyhow `format_err` with no source, so its
/// Debug output is the message alone:
///
/// - the inlined `ensure_dirs` of the tracker's parent (0x1504f40,
///   0x1504660), which comes before any staging: error 0x1500b90,
///   `ensure_dirs {dir}: {io}` (0x431532);
/// - the staged write in 0x15024a0: error 0x15026e0,
///   `write_bytes_to_file {staged}, {path}: {io}` (0x43caba);
/// - the move 0x1502da0 when the staged file has no metadata: `mv {staged}`
///   (0x446b0f through `{}` 0x43b857);
/// - the runner 0x1535fd0 (output tag 0): the same `ensure_dirs` text for
///   its `shell_rs_out` directory (0x15020f0 at 0x1536072), then
///   `spawn error {cmd}: {io}` (0x43367f), `wait error {cmd}: {io}`
///   (0x438878) or `Shell::wait_inner failed, cmd: {cmd}` (0x4345c9), where
///   `cmd` is `(mv {staged} {path}) > /dev/null 2>&1` (0x44e478), with
///   both paths quoted by shlex 1.3.0 (0x15b0450, quoter 0x5c67050). A
///   word that contains `2>&1` leaves the rendered text unwrapped.
///
/// `staged` lies below `{cham_dir}/tmp/` or its `/tmp/` fallback, where
/// `cham_dir` is the staging base and the tracker directory's parent.
pub fn anyhow_write_error(path: &str, error: &io::Error) -> Option<String> {
    let text = error.to_string();
    let dir = Path::new(path).parent().filter(|dir| dir.to_str().is_some()).unwrap_or(Path::new(path));
    let base = dir.parent().and_then(Path::to_str).unwrap_or("");
    let below = |s: &str, relative: &str| {
        [format!("{base}/tmp/{relative}"), format!("/tmp/{base}/tmp/{relative}")]
            .iter()
            .any(|prefix| s.strip_prefix(prefix.as_str()).is_some_and(|rest| !rest.contains(['/', ' '])))
    };
    let staged = |s: &str| below(s, "fu_write_string_to_file_tmp/");
    // The runner's text for `mv {staged} {path}`, rendered by 0x15b0450
    // (shlex 1.3.0) and wrapped unless a word contains `2>&1`.
    let command = |s: &str| {
        let rendered = match s.strip_prefix('(').and_then(|s| s.strip_suffix(") > /dev/null 2>&1")) {
            Some(inner) if !inner.contains("2>&1") => inner,
            _ if s.contains("2>&1") => s,
            _ => return false,
        };
        rendered_words(rendered).is_some_and(|words| {
            matches!(words.as_slice(), [mv, from, to] if mv == "mv" && to == path && staged(from))
        })
    };
    let io_after = |prefix: &str| {
        text.strip_prefix(prefix).is_some_and(|rest| {
            rest.match_indices(": ").any(|(at, _)| command(&rest[..at]))
        })
    };
    let grounded = text.starts_with(&format!("ensure_dirs {}: ", dir.display()))
        || (text.starts_with("write_bytes_to_file ") && text.contains(&format!(", {path}: ")))
        || text.strip_prefix("mv ").is_some_and(staged)
        || text.strip_prefix("ensure_dirs ").and_then(|s| s.split_once(": ")).is_some_and(|(d, _)| {
            [format!("{base}/tmp/shell_rs_out"), format!("/tmp/{base}/tmp/shell_rs_out")].contains(&d.to_owned())
        })
        || io_after("spawn error ")
        || io_after("wait error ")
        || text.strip_prefix("Shell::wait_inner failed, cmd: ").is_some_and(command);
    grounded.then_some(text)
}

/// The std 1.95.0 default hook (rustc 59807616, no `set_hook` in #115) for
/// the unwrap at `location`. The template is 0x434fac,
/// `\nthread '{name}' ({id}) panicked at {location}:\n{msg}\n`, and the note is 0x949141.
/// `id` is the OS thread id, which is the process id on the main thread.
/// The model covers only a disabled backtrace: `RUST_BACKTRACE` unset or
/// `0` (hook style Off, first panic), and `RUST_LIB_BACKTRACE` unset or `0`,
/// so anyhow captures nothing to append. Otherwise it returns `Err`.
pub fn panic_report(
    location: &str,
    error: &str,
    thread: &str,
    id: u64,
    rust_backtrace: Option<&str>,
    rust_lib_backtrace: Option<&str>,
) -> Result<String, String> {
    let off = |value: Option<&str>| matches!(value, None | Some("0"));
    if !off(rust_backtrace) || !off(rust_lib_backtrace) {
        return Err(format!(
            "send-slack-alert: #115 panics at {location} with a backtrace enabled; the backtrace output \
             is not reconstructed: {error}"
        ));
    }
    Ok(format!(
        "\nthread '{thread}' ({id}) panicked at {location}:\n{UNWRAP_MESSAGE}: {error}\n\
         note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
    ))
}

/// The lines one report prints when the sink 0x150b310 is entered while this
/// thread holds `crit_msg_state`. This happens whenever a tracker load fails,
/// because the loaders and the handler run under the lock.
///
/// The worker 0x154bec0 pushes the lazy key and the caller Location onto the
/// thread-local holder list (0x15d3a10, push at 0x15d3cef..0x15d3d14) before
/// it locks 0x1544990. A nested sink call finds that entry (0x15d3ff0) and
/// calls `_eprint` with "lazy mutex: {}\n" (0x448a8e, 0x150b788). It does
/// not lock. It then asks the occurrence counter 0x1563d10 about
/// [`DROP_SITE`]. Only on `Some(n)` does it print
/// "[error] {} n_occurrences={}\n" (0x448b05) around "dropping alert: {}"
/// (0x448b64), at 0x150b915.
pub fn reentrant_report(message: &str, occurrences: Option<u64>) -> Vec<String> {
    let mut lines = vec![format!("lazy mutex: {LAZY_NAME}\n")];
    if let Some(n) = occurrences {
        lines.push(format!("[error] dropping alert: {message} n_occurrences={n}\n"));
    }
    lines
}

/// Both loaders (0x154a5f0, 0x154a0b0) send template 0x43dc01 with the
/// anyhow error inside the `{}` template 0x43b857.
pub fn loader_report(error: &str) -> String {
    format!("could not load file, using default value. Error: {error}")
}

/// The handler sends template 0x443c67 (0x1509f08) when the ignore
/// tracker's error word +0x78 is set. The argument is the stored anyhow
/// error (0x14c29f0 -> Display 0x1456ae0).
pub fn handler_report(error: &str) -> String {
    format!("Last load of FileModTimeTracker failed: {error}")
}

/// Decide from the chain and the two tracker files. `read` returns the file
/// bytes when the path is a regular file (0x1500d20), `None` when it is not,
/// and an error when a regular file cannot be read. Only the `None` case
/// makes `write` publish the default through 0x15024a0, in
/// initializer order, and the tracker holds the default without rereading.
/// `occurrence` is the counter 0x1563d10 for [`DROP_SITE`].
pub fn plan(
    chain: ChainName,
    cham_dir: &str,
    mut read: impl FnMut(&str) -> Result<Option<Vec<u8>>, String>,
    mut write: impl FnMut(&str, &[u8]) -> io::Result<()>,
    mut occurrence: impl FnMut() -> Option<u64>,
) -> Plan {
    if chain != ChainName::Local {
        return Plan::Refused(format!(
            "send-slack-alert: --chain {chain:?} configures crit_msg_state through the public address \
             lookup 0x1562670 and enables Slack delivery; live networking is disabled offline"
        ));
    }
    let mut lines = Vec::new();
    let mut ignore_error = None;
    for (name, location) in TRACKERS.into_iter().zip(UNWRAP_SITES) {
        let path = tracker_path(cham_dir, name);
        let bytes = match read(&path) {
            // A regular file that cannot be read is a loader failure, like
            // one that does not decode: report it and keep the file, rather
            // than treating it as missing and overwriting it with `[]`.
            Err(error) => {
                lines.extend(reentrant_report(&loader_report(&error), occurrence()));
                if name == TRACKERS[0] {
                    ignore_error = Some(error);
                }
                continue;
            }
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if let Some(default) = default_tracker_bytes(&path) {
                    if let Err(error) = write(&path, default) {
                        // Every frame from the unwrap to the executor 0x2ae41e0
                        // has a cleanup or no row, and the executor unwinds to
                        // `lang_start_internal` (RE-008-node115-panic-exit-paths).
                        return match anyhow_write_error(&path, &error) {
                            Some(error) => Plan::Panicked { lines, location, error },
                            None => Plan::Refused(format!(
                                "send-slack-alert: writing the default {path} failed ({error}); #115 unwraps \
                                 this at {location}, but the error text of this step is not mapped"
                            )),
                        };
                    }
                }
                continue;
            }
        };
        // A decoded ack list is stored at state +0x90 (tracker +0x18, error
        // word +0x48 cleared) and is not read again on this path. Neither
        // the lock holder 0x1544990, the handler 0x1509b70, the sink 0x150b310
        // nor the worker 0x154bec0 addresses state +0x90..+0xf0.
        let error = if name == TRACKERS[0] {
            read_text::<CritMsgIgnores>(&path, &bytes).err()
        } else {
            read_text::<BugAlertAcks>(&path, &bytes).err()
        };
        if let Some(error) = error {
            // The loader keeps the (8, 0) fallback, stores the error in its
            // word +0x48 (0x154a692, 0x154a152) and reports it.
            lines.extend(reentrant_report(&loader_report(&error), occurrence()));
            if name == TRACKERS[0] {
                ignore_error = Some(error);
            }
        }
    }
    // The handler reports a stored ignore error (0x1509eb0) before the
    // matcher, which finds no rule in the fallback. Both end at 0x150a8f1.
    if let Some(error) = ignore_error {
        lines.extend(reentrant_report(&handler_report(&error), occurrence()));
    }
    Plan::Silent(lines)
}

/// The text branch of `read_typed` (0x1503670, 0x15039e0): `read_to_string`
/// and then serde_json `from_str` (0x1574d70) with its trailing-input check.
/// The errors are the anyhow messages of closures 0x15040b0 (template
/// 0x43aa89) and 0x15041b0 (template 0x434554), path first.
pub fn read_text<T: serde::de::DeserializeOwned>(path: &str, bytes: &[u8]) -> Result<T, String> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        // The same std error as fs::read_to_string::inner 0x5ca4940.
        Err(_) => {
            let error = io::read_to_string(bytes).expect_err("invalid UTF-8");
            return Err(format!("read_to_string: {path}: {error}"));
        }
    };
    serde_json::from_str(text).map_err(|error| format!("serde_json::from_str: {path}: {error}"))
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
/// A regular file that cannot be read is an error, not a missing file.
pub fn read_regular(path: &str) -> Result<Option<Vec<u8>>, String> {
    if !node115_base::daily_liner::is_file(path) {
        return Ok(None);
    }
    std::fs::read(path)
        .map(Some)
        .map_err(|error| format!("read_to_string: {path}: {error}"))
}

/// The whole case. `sleep` is called once on the silent path, after the
/// report lines are written to stderr.
pub fn run(
    chain: ChainName,
    cham_dir: &str,
    msg: &str,
    read: impl FnMut(&str) -> Result<Option<Vec<u8>>, String>,
    write: impl FnMut(&str, &[u8]) -> io::Result<()>,
    sleep: impl FnOnce(Duration),
) -> Result<(), Failure> {
    run_with(
        chain,
        cham_dir,
        msg,
        read,
        write,
        || node115_base::occurrences::occurrence(DROP_SITE, Instant::now()),
        |line| eprint!("{line}"),
        sleep,
    )
}

/// [`run`] with the occurrence counter and the stderr writer passed in.
#[allow(clippy::too_many_arguments)]
pub fn run_with(
    chain: ChainName,
    cham_dir: &str,
    msg: &str,
    read: impl FnMut(&str) -> Result<Option<Vec<u8>>, String>,
    write: impl FnMut(&str, &[u8]) -> io::Result<()>,
    occurrence: impl FnMut() -> Option<u64>,
    mut stderr: impl FnMut(&str),
    sleep: impl FnOnce(Duration),
) -> Result<(), Failure> {
    let _message = alert_message(msg);
    match plan(chain, cham_dir, read, write, occurrence) {
        Plan::Silent(lines) => {
            for line in &lines {
                stderr(line);
            }
            sleep(SETTLE);
            Ok(())
        }
        Plan::Panicked { lines, location, error } => {
            for line in &lines {
                stderr(line);
            }
            Err(Failure::Panicked { location, error })
        }
        Plan::Refused(reason) => Err(Failure::Refused(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, collections::HashMap};

    fn no_write(path: &str, _: &[u8]) -> io::Result<()> {
        panic!("unexpected write of {path}")
    }

    /// A fresh process: the 0x1563d10 counter returns the powers of two.
    fn counter() -> impl FnMut() -> Option<u64> {
        let mut n = 0u64;
        move || {
            n += 1;
            n.is_power_of_two().then_some(n)
        }
    }

    /// Run the case on these files with no writes; return the result, the
    /// stderr lines and whether it slept.
    fn outcome(map: &HashMap<String, Vec<u8>>) -> (Result<(), Failure>, Vec<String>, bool) {
        let mut lines = Vec::new();
        let slept = Cell::new(false);
        let result = run_with(
            ChainName::Local,
            "/c",
            "x",
            |p| Ok(map.get(p).cloned()),
            no_write,
            counter(),
            |line| lines.push(line.to_string()),
            |_| slept.set(true),
        );
        (result, lines, slept.get())
    }

    const LAZY: &str = "lazy mutex: crit_msg_state\n";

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
        let result = run(ChainName::Local, "/c", "x", |p| Ok(map.get(p).cloned()), no_write, |d| slept.set(Some(d)));
        assert_eq!(result, Ok(()));
        assert_eq!(slept.get(), Some(Duration::from_secs_f64(5.0)));
    }

    #[test]
    fn configured_chains_are_refused_before_reading() {
        for chain in [ChainName::Sandbox, ChainName::Testnet, ChainName::Mainnet] {
            let reads = Cell::new(0);
            let outcome = plan(chain, "/c", |_| {
                reads.set(reads.get() + 1);
                Ok(Some(b"[]".to_vec()))
            }, no_write, || panic!("counted"));
            assert!(matches!(outcome, Plan::Refused(ref r) if r.contains("0x1562670")), "{chain:?}");
            assert_eq!(reads.get(), 0);
        }
    }

    #[test]
    fn an_undecodable_ack_list_reports_once_through_the_reentrant_sink() {
        let map = files(&[("crit_msg_ignore", "[]"), ("bug_alert_ack", "{")]);
        let (result, lines, slept) = outcome(&map);
        assert_eq!(result, Ok(()));
        assert!(slept);
        assert_eq!(
            lines,
            [
                LAZY.to_string(),
                "[error] dropping alert: could not load file, using default value. Error: \
                 serde_json::from_str: /c/file_mod_time_tracker/bug_alert_ack.json: invalid type: map, \
                 expected a sequence at line 1 column 0 n_occurrences=1\n"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn an_undecodable_ignore_list_reports_at_load_and_again_in_the_handler() {
        let map = files(&[("crit_msg_ignore", "{}"), ("bug_alert_ack", "[]")]);
        let (result, lines, slept) = outcome(&map);
        assert_eq!(result, Ok(()));
        assert!(slept);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert_eq!(lines[0], LAZY);
        assert_eq!(lines[2], LAZY);
        let load = lines[1].strip_prefix("[error] dropping alert: could not load file, using default value. Error: ");
        let load = load.and_then(|rest| rest.strip_suffix(" n_occurrences=1\n")).unwrap();
        let again = lines[3].strip_prefix("[error] dropping alert: Last load of FileModTimeTracker failed: ");
        let again = again.and_then(|rest| rest.strip_suffix(" n_occurrences=2\n")).unwrap();
        assert_eq!(load, again);
        assert_eq!(Err(load.to_string()), read_text::<CritMsgIgnores>(&tracker_path("/c", "crit_msg_ignore"), b"{}").map(drop));
        assert!(load.starts_with("serde_json::from_str: /c/file_mod_time_tracker/crit_msg_ignore.json: "), "{load}");
    }

    #[test]
    fn the_third_report_prints_only_the_lazy_mutex_line() {
        // Ignore load (1), ack load (2), handler (3 is not a power of two).
        let mut map = files(&[("bug_alert_ack", "[] x")]);
        map.insert(tracker_path("/c", "crit_msg_ignore"), b"[\xff]".to_vec());
        let (result, lines, _) = outcome(&map);
        assert_eq!(result, Ok(()));
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!([&lines[0], &lines[2], &lines[4]], [LAZY; 3]);
        assert_eq!(
            lines[1],
            "[error] dropping alert: could not load file, using default value. Error: read_to_string: \
             /c/file_mod_time_tracker/crit_msg_ignore.json: stream did not contain valid UTF-8 n_occurrences=1\n"
        );
        assert_eq!(
            lines[3],
            "[error] dropping alert: could not load file, using default value. Error: serde_json::from_str: \
             /c/file_mod_time_tracker/bug_alert_ack.json: trailing characters at line 1 column 4 n_occurrences=2\n"
        );
    }

    #[test]
    fn report_lines_follow_templates_0x448a8e_0x448b05_and_0x448b64() {
        assert_eq!(reentrant_report("m", None), [LAZY]);
        assert_eq!(reentrant_report("m", Some(8)), [LAZY, "[error] dropping alert: m n_occurrences=8\n"]);
        assert_eq!(loader_report("e"), "could not load file, using default value. Error: e");
        assert_eq!(handler_report("e"), "Last load of FileModTimeTracker failed: e");
        assert_eq!(DROP_SITE, CodeLocation { fln: "base/src/crit_msg.rs", line: 0x60 });
    }

    #[test]
    fn decodable_ack_lists_are_silent_and_bad_ack_records_are_reported() {
        for acks in [
            r#"[{"code_location":"crit_msg.rs:1:1","last_seen_before":"2024-02-29T00:00:00"}]"#,
            r#"[{"x":1,"last_seen_before":"+12024-03-01T23:59:59.5","code_location":""}]"#,
            r#"[["a.rs:2:3","2030-01-01T00:00:00"],{"code_l\u006fcation":"b","last_seen_before":"2001-01-01T00:00:00"}]"#,
        ] {
            let map = files(&[("crit_msg_ignore", "[]"), ("bug_alert_ack", acks)]);
            let slept = Cell::new(false);
            let result = run(ChainName::Local, "/c", "x", |p| Ok(map.get(p).cloned()), no_write, |_| slept.set(true));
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
            let (result, lines, slept) = outcome(&map);
            assert_eq!(result, Ok(()), "{acks}");
            assert!(slept);
            assert_eq!(lines.len(), 2, "{acks}");
            assert!(lines[1].contains("/c/file_mod_time_tracker/bug_alert_ack.json: "), "{acks}");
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
            let result = run(ChainName::Local, "/c", "x", |p| Ok(map.get(p).cloned()), no_write, |_| slept.set(true));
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
    fn an_undecodable_ignore_list_still_lets_the_ack_default_be_written() {
        let map = files(&[("crit_msg_ignore", r#"[{"until":"x","required_matches":[]}]"#)]);
        let written = std::cell::RefCell::new(Vec::new());
        let mut lines = Vec::new();
        let slept = Cell::new(false);
        let result = run_with(
            ChainName::Local,
            "/c",
            "x",
            |p| Ok(map.get(p).cloned()),
            |p, b| {
                written.borrow_mut().push((p.to_string(), b.to_vec()));
                Ok(())
            },
            counter(),
            |line| lines.push(line.to_string()),
            |_| slept.set(true),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[1].contains("crit_msg_ignore.json: input contains invalid characters"), "{lines:?}");
        assert_eq!(*written.borrow(), [(tracker_path("/c", "bug_alert_ack"), b"[]".to_vec())]);
        assert!(slept.get());
    }

    #[test]
    fn an_unreadable_tracker_is_reported_and_not_overwritten_with_the_default() {
        let written = std::cell::RefCell::new(Vec::new());
        let mut lines = Vec::new();
        let slept = Cell::new(false);
        let result = run_with(
            ChainName::Local,
            "/c",
            "x",
            |p| {
                if p.ends_with("crit_msg_ignore.json") {
                    Err(format!("read_to_string: {p}: Permission denied (os error 13)"))
                } else {
                    Ok(Some(b"[]".to_vec()))
                }
            },
            |p, b| {
                written.borrow_mut().push((p.to_string(), b.to_vec()));
                Ok(())
            },
            counter(),
            |line| lines.push(line.to_string()),
            |_| slept.set(true),
        );
        assert_eq!(result, Ok(()));
        assert!(written.borrow().is_empty(), "{written:?}");
        assert!(lines.iter().any(|line| line.contains("could not load file")), "{lines:?}");
        assert!(slept.get());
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
                |p| Ok(map.get(p).cloned()),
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
    fn an_unmapped_default_write_failure_is_refused_and_stops_the_initializer() {
        let writes = Cell::new(0);
        let slept = Cell::new(false);
        let result = run(
            ChainName::Local,
            "/c",
            "x",
            |_| Ok(None),
            |_, _| {
                writes.set(writes.get() + 1);
                Err(io::Error::other("read-only"))
            },
            |_| slept.set(true),
        );
        let Err(Failure::Refused(err)) = result else { panic!("{result:?}") };
        assert!(err.contains("crit_msg_ignore.json") && err.contains("read-only"), "{err}");
        assert!(err.contains(UNWRAP_SITES[0]), "{err}");
        assert_eq!(writes.get(), 1);
        assert!(!slept.get());
    }

    #[test]
    fn a_grounded_default_write_failure_panics_at_the_initializer_line() {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let ensure = |path: &str| {
            let dir = Path::new(path).parent().unwrap().display().to_string();
            io::Error::new(io::ErrorKind::PermissionDenied, format!("ensure_dirs {dir}: {}", denied()))
        };
        let staged = |path: &str| {
            io::Error::other(format!("write_bytes_to_file /c/tmp/fu_write_string_to_file_tmp/n, {path}: {}", denied()))
        };
        for (at, make) in [(0usize, &ensure as &dyn Fn(&str) -> io::Error), (1, &staged), (1, &ensure)] {
            let map = if at == 1 { files(&[("crit_msg_ignore", "[]")]) } else { files(&[]) };
            let writes = Cell::new(0);
            let slept = Cell::new(false);
            let result = run(
                ChainName::Local,
                "/c",
                "x",
                |p| Ok(map.get(p).cloned()),
                |p, _| {
                    writes.set(writes.get() + 1);
                    Err(make(p))
                },
                |_| slept.set(true),
            );
            let path = tracker_path("/c", TRACKERS[at]);
            assert_eq!(result, Err(Failure::Panicked { location: UNWRAP_SITES[at], error: make(&path).to_string() }));
            assert_eq!(writes.get(), 1);
            assert!(!slept.get());
        }
        // Another directory, or another destination, is not the writer's text.
        let other = io::Error::other("ensure_dirs /c/tmp/other: Permission denied (os error 13)");
        assert_eq!(anyhow_write_error(&tracker_path("/c", TRACKERS[0]), &other), None);
        let other = io::Error::other("write_bytes_to_file /s, /elsewhere.json: x");
        assert_eq!(anyhow_write_error(&tracker_path("/c", TRACKERS[0]), &other), None);
    }

    #[test]
    fn move_and_runner_texts_are_grounded_only_for_this_tracker() {
        let path = tracker_path("/c", TRACKERS[1]);
        let cmd = |staged: &str, to: &str| format!("(mv {staged} {to}) > /dev/null 2>&1");
        let staged = "/c/tmp/fu_write_string_to_file_tmp/2024-01-02_03:04:05.5_7";
        let fallback = "/tmp//c/tmp/fu_write_string_to_file_tmp/n";
        let grounded = [
            format!("mv {staged}"),
            format!("mv {fallback}"),
            "ensure_dirs /c/tmp/shell_rs_out: Permission denied (os error 13)".to_owned(),
            "ensure_dirs /tmp//c/tmp/shell_rs_out: Not a directory (os error 20)".to_owned(),
            format!("spawn error {}: No such file or directory (os error 2)", cmd(staged, &path)),
            format!("wait error {}: Interrupted system call (os error 4)", cmd(fallback, &path)),
            format!("Shell::wait_inner failed, cmd: {}", cmd(staged, &path)),
        ];
        for text in grounded {
            let error = io::Error::other(text.clone());
            assert_eq!(anyhow_write_error(&path, &error), Some(text));
        }
        let other = tracker_path("/c", TRACKERS[0]);
        let refused = [
            "mv /elsewhere/tmp/fu_write_string_to_file_tmp/n".to_owned(),
            "mv /c/tmp/fu_write_string_to_file_tmp/a/b".to_owned(),
            "ensure_dirs /d/tmp/shell_rs_out: x".to_owned(),
            format!("Shell::wait_inner failed, cmd: {}", cmd(staged, &other)),
            format!("Shell::wait_inner failed, cmd: {}", cmd("/c/tmp/other/n", &path)),
            format!("Shell::wait_inner failed, cmd: mv {staged} {path}"),
            format!("spawn error {}", cmd(staged, &path)),
            format!("{} exited with exit status: 1", "mv"),
        ];
        for text in refused {
            assert_eq!(anyhow_write_error(&path, &io::Error::other(text.clone())), None, "{text}");
        }
    }

    /// shlex 1.3.0 quotes a `cham_dir` with a space or `=`. A `2>&1` inside a
    /// word makes the runner keep the text unwrapped (0x15360e5).
    #[test]
    fn quoted_runner_texts_are_grounded_only_when_they_reparse() {
        for (base, q) in [("/h o", "'/h o"), ("/a=b", "'/a=b")] {
            let path = tracker_path(base, TRACKERS[0]);
            let staged = format!("{base}/tmp/fu_write_string_to_file_tmp/n");
            let text = format!(
                "Shell::wait_inner failed, cmd: (mv {q}/tmp/fu_write_string_to_file_tmp/n' {q}/file_mod_time_tracker/crit_msg_ignore.json') > /dev/null 2>&1"
            );
            assert_eq!(anyhow_write_error(&path, &io::Error::other(text.clone())), Some(text));
            // Unquoted, the same paths are not what the renderer produces.
            let raw = format!("Shell::wait_inner failed, cmd: (mv {staged} {path}) > /dev/null 2>&1");
            assert_eq!(anyhow_write_error(&path, &io::Error::other(raw.clone())), None, "{raw}");
        }
        let path = tracker_path("/x2>&1", TRACKERS[1]);
        let rendered = "mv '/x2>&1/tmp/fu_write_string_to_file_tmp/n' '/x2>&1/file_mod_time_tracker/bug_alert_ack.json'";
        for (text, want) in [
            (format!("Shell::wait_inner failed, cmd: {rendered}"), true),
            (format!("Shell::wait_inner failed, cmd: ({rendered}) > /dev/null 2>&1"), false),
        ] {
            let got = anyhow_write_error(&path, &io::Error::other(text.clone()));
            assert_eq!(got.is_some(), want, "{text}");
        }
    }

    #[test]
    fn reports_made_before_the_ack_panic_are_printed_first() {
        let map = files(&[("crit_msg_ignore", "{}")]);
        let mut lines = Vec::new();
        let path = tracker_path("/c", TRACKERS[1]);
        let text = format!("ensure_dirs /c/file_mod_time_tracker: {}", io::Error::from(io::ErrorKind::PermissionDenied));
        let result = run_with(
            ChainName::Local,
            "/c",
            "x",
            |p| Ok(map.get(p).cloned()),
            |p, _| {
                assert_eq!(p, path);
                Err(io::Error::other(text.clone()))
            },
            counter(),
            |line| lines.push(line.to_string()),
            |_| panic!("no sleep after a panic"),
        );
        assert_eq!(result, Err(Failure::Panicked { location: UNWRAP_SITES[1], error: text }));
        // The ignore loader's report is made; the handler's never is.
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[0], LAZY);
    }

    #[test]
    fn the_panic_report_follows_the_std_hook_and_note() {
        let want = "\nthread 'main' (42) panicked at base/src/crit_msg.rs:766:13:\n\
                    called `Result::unwrap()` on an `Err` value: ensure_dirs /c: e\n\
                    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n";
        for (bt, lib) in [(None, None), (Some("0"), None), (None, Some("0")), (Some("0"), Some("0"))] {
            assert_eq!(panic_report(UNWRAP_SITES[0], "ensure_dirs /c: e", "main", 42, bt, lib).as_deref(), Ok(want));
        }
        for (bt, lib) in [(Some("1"), None), (Some("full"), None), (None, Some("1")), (Some(""), None)] {
            assert!(panic_report(UNWRAP_SITES[0], "e", "main", 42, bt, lib).is_err(), "{bt:?} {lib:?}");
        }
        assert_eq!(UNWRAP_MESSAGE.len(), 0x2b);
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
