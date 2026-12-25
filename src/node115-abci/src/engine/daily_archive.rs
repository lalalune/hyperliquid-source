//! The daily archive owner in node #115 at 0x38c40f0..0x38c51ee.
//! All host operations are supplied by the caller.
use std::{collections::BTreeSet, fmt, path::Path};

use super::{EvmCheckpointEntry, TAR_COMPLETE_MARKER, archive_marker};

const PERIODIC_STATUSES: &str = "periodic_abci_state_statuses";

/// Both warning paths return an empty member vector.
#[derive(Debug, PartialEq, Eq)]
pub enum DailyArchiveWarning<'a> {
    NoMatchingCheckpoints,
    AlreadyExists(&'a str),
}

impl DailyArchiveWarning<'_> {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::NoMatchingCheckpoints => "no evm state checkpoints to tar",
            Self::AlreadyExists(_) => "daily evm checkpoint tar already exists, skipping",
        }
    }
}

/// Operations at the archive owner's call boundaries. The two roots may differ.
/// The status and output directories use STATIC_CONFIG.cham_dir. Only tar's
/// member root and the input scan use the database home.
pub trait DailyArchiveIo {
    type Error;

    fn cham_dir(&self) -> &String;
    fn db_home(&self) -> impl fmt::Display;
    fn is_dir(&mut self, path: &str) -> bool;
    fn error(&mut self, message: fmt::Arguments<'_>) -> Self::Error;
    /// Return full non-directory paths from the requested status directory.
    fn status_paths(&mut self, path: &str) -> Result<BTreeSet<String>, Self::Error>;
    fn scan_checkpoints(&mut self) -> Result<Vec<EvmCheckpointEntry>, Self::Error>;
    fn suffix(&mut self) -> u64;
    fn is_file(&mut self, path: &str) -> bool;
    fn warn(&mut self, warning: DailyArchiveWarning<'_>);
    /// The first word is "tar". Preserve every byte, including both double
    /// quotes in the exclusion word. Propagate failures of argument quoting
    /// (including an embedded NUL) or the command itself.
    fn run_tar(&mut self, words: &[&str]) -> Result<(), Self::Error>;
    fn ensure_parent(&mut self, target: &str) -> Result<(), Self::Error>;
    fn remove_if_exists(&mut self, temporary: &str) -> Result<bool, Self::Error>;
    fn promote(&mut self, temporary: &str, target: &str) -> Result<(), Self::Error>;
    fn touch(&mut self, marker: &str) -> Result<(), Self::Error>;
}

/// Attempt the archive for a day displayed as YYYYMMDD. The maintenance
/// caller supplies the previous UTC day. This returns the attempted decimal
/// member names, even if publication or one of the marker writes failed.
pub fn archive_daily_evm_checkpoints<I: DailyArchiveIo>(
    io: &mut I,
    day: impl fmt::Display,
) -> Result<Vec<String>, I::Error> {
    let dir = format!("{}/{day}", status_base(io));
    if !io.is_dir(&dir) {
        return Err(io.error(format_args!(
            "periodic_abci_state_status_base_dir does not exist: {dir}"
        )));
    }
    let names = status_names(io, &dir)?;
    let mut rows = io.scan_checkpoints()?;
    rows.sort_by_key(|row| row.height);
    let selected: Vec<_> = rows
        .iter()
        .filter(|row| names.contains(&row.height.to_string()))
        .collect();
    if selected.is_empty() {
        io.warn(DailyArchiveWarning::NoMatchingCheckpoints);
        return Ok(Vec::new());
    }
    let (first, last) = (selected[0].height, selected[selected.len() - 1].height);
    let temporary = format!(
        "/tmp/evm_state_checkpoints_{first}_{last}_{}.tar",
        io.suffix()
    );
    let target = format!(
        "{}/data/daily_evm_checkpoints/{day}/{first}_{last}.tar",
        *io.cham_dir()
    );
    if io.is_file(&target) {
        io.warn(DailyArchiveWarning::AlreadyExists(&target));
        return Ok(Vec::new());
    }

    let root = checkpoint_root(io.db_home());
    let members: Vec<_> = selected.iter().map(|row| row.height.to_string()).collect();
    // The output of this format program is one input to shlex::try_join.
    let exclude = format!("--exclude=\"**/{}\"", TAR_COMPLETE_MARKER);
    let words: Vec<_> = ["tar", &exclude, "-C", &root, "-cf", &temporary]
        .into_iter()
        .chain(members.iter().map(String::as_str))
        .collect();
    io.run_tar(&words)?;

    let _ = io.ensure_parent(&target);
    if io.is_file(&target) {
        let _ = io.remove_if_exists(&temporary).ok();
    } else if io.is_file(&temporary) {
        let _ = io.promote(&temporary, &target);
    }
    for row in selected {
        mark(io, row);
    }
    Ok(members)
}

fn status_base(io: &impl DailyArchiveIo) -> String {
    format!("{}/data/{}", *io.cham_dir(), PERIODIC_STATUSES)
}

fn status_names<I: DailyArchiveIo>(io: &mut I, dir: &str) -> Result<BTreeSet<String>, I::Error> {
    Ok(io
        .status_paths(dir)?
        .into_iter()
        .map(|path| {
            Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&path)
                .to_owned()
        })
        .collect())
}

fn checkpoint_root(home: impl fmt::Display) -> String {
    format!("{home}/checkpoint")
}

fn mark(io: &mut impl DailyArchiveIo, row: &EvmCheckpointEntry) {
    archive_marker::mark_directory(&row.dir, |path| io.touch(path));
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const DAY: &str = "20260228";
    const STATUS: &str = "cham//data/periodic_abci_state_statuses/20260228";
    const OUTPUT: &str = "cham//data/daily_evm_checkpoints/20260228/4_4.tar";
    const TEMP: &str = "/tmp/evm_state_checkpoints_4_4_23.tar";

    #[derive(PartialEq, Eq)]
    enum Stop {
        Missing,
        List,
        Scan,
        Run,
        None,
    }

    struct Fixture {
        cham: String,
        home: String,
        stop: Stop,
        names: BTreeSet<String>,
        rows: Vec<EvmCheckpointEntry>,
        regular: VecDeque<bool>,
        calls: Vec<String>,
        words: Vec<String>,
        marks: Vec<String>,
    }

    impl Fixture {
        fn new(stop: Stop, regular: &[bool]) -> Self {
            Self {
                cham: "cham/".into(),
                home: "db home/".into(),
                stop,
                names: ["x/4", "x/04", "x/3.json", "x/+3", "x/3 ", "another/4"]
                    .map(str::to_owned)
                    .into(),
                rows: vec![
                    entry("first/", 4),
                    entry("unmatched/4", 3),
                    entry("second", 4),
                ],
                regular: regular.iter().copied().collect(),
                calls: Vec::new(),
                words: Vec::new(),
                marks: Vec::new(),
            }
        }

        fn record(&mut self, s: &str) {
            self.calls.push(s.to_owned());
        }
    }

    fn entry(dir: &str, height: u64) -> EvmCheckpointEntry {
        EvmCheckpointEntry {
            dir: dir.into(),
            height,
        }
    }

    impl DailyArchiveIo for Fixture {
        type Error = String;

        fn cham_dir(&self) -> &String {
            &self.cham
        }
        fn db_home(&self) -> impl fmt::Display {
            &self.home
        }
        fn error(&mut self, message: fmt::Arguments<'_>) -> Self::Error {
            message.to_string()
        }
        fn is_dir(&mut self, dir: &str) -> bool {
            assert_eq!(dir, STATUS);
            self.record("dir");
            self.stop != Stop::Missing
        }
        fn status_paths(&mut self, dir: &str) -> Result<BTreeSet<String>, Self::Error> {
            assert_eq!(dir, STATUS);
            self.record("list");
            if self.stop == Stop::List {
                return Err("list".into());
            }
            Ok(std::mem::take(&mut self.names))
        }
        fn scan_checkpoints(&mut self) -> Result<Vec<EvmCheckpointEntry>, Self::Error> {
            self.record("scan");
            if self.stop == Stop::Scan {
                return Err("scan".into());
            }
            Ok(std::mem::take(&mut self.rows))
        }
        fn suffix(&mut self) -> u64 {
            self.record("suffix");
            23
        }
        fn is_file(&mut self, path: &str) -> bool {
            self.record(path);
            self.regular.pop_front().expect("unexpected file check")
        }
        fn warn(&mut self, warning: DailyArchiveWarning<'_>) {
            self.record(warning.message());
            if let DailyArchiveWarning::AlreadyExists(target) = warning {
                assert_eq!(target, OUTPUT);
            }
        }
        fn run_tar(&mut self, words: &[&str]) -> Result<(), Self::Error> {
            self.record("tar");
            self.words = words.iter().map(|s| s.to_string()).collect();
            if self.stop == Stop::Run {
                return Err("run".into());
            }
            Ok(())
        }
        fn ensure_parent(&mut self, target: &str) -> Result<(), Self::Error> {
            self.record("prepare");
            self.record(target);
            Err("prepare".into())
        }
        fn remove_if_exists(&mut self, temporary: &str) -> Result<bool, Self::Error> {
            self.record("remove");
            self.record(temporary);
            Err("remove".into())
        }
        fn promote(&mut self, temporary: &str, target: &str) -> Result<(), Self::Error> {
            self.record("promote");
            self.record(temporary);
            self.record(target);
            Err("promote".into())
        }
        fn touch(&mut self, marker: &str) -> Result<(), Self::Error> {
            self.record("mark");
            self.marks.push(marker.to_owned());
            Err("touch".into())
        }
    }

    #[test]
    fn failures_stop_before_publication() {
        let message = format!("periodic_abci_state_status_base_dir does not exist: {STATUS}");
        for (stop, error, calls) in [
            (Stop::Missing, message.as_str(), vec!["dir"]),
            (Stop::List, "list", vec!["dir", "list"]),
            (Stop::Scan, "scan", vec!["dir", "list", "scan"]),
            (
                Stop::Run,
                "run",
                vec!["dir", "list", "scan", "suffix", OUTPUT, "tar"],
            ),
        ] {
            let mut io = Fixture::new(stop, &[false]);
            assert_eq!(
                archive_daily_evm_checkpoints(&mut io, DAY).unwrap_err(),
                error
            );
            assert_eq!(io.calls, calls);
            assert!(io.marks.is_empty());
        }
    }

    #[test]
    fn skip_paths_return_no_members_and_never_run_tar() {
        let mut io = Fixture::new(Stop::None, &[]);
        io.names = ["nonmember/04".into()].into();
        assert!(
            archive_daily_evm_checkpoints(&mut io, DAY)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            io.calls,
            ["dir", "list", "scan", "no evm state checkpoints to tar"]
        );
        let mut io = Fixture::new(Stop::None, &[true]);
        assert!(
            archive_daily_evm_checkpoints(&mut io, DAY)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            io.calls,
            [
                "dir",
                "list",
                "scan",
                "suffix",
                OUTPUT,
                "daily evm checkpoint tar already exists, skipping"
            ]
        );
    }

    #[test]
    fn the_second_final_check_controls_disposition_and_ordinary_errors_do_not_stop_marking() {
        for (checks, disposition) in [
            (&[false, true][..], vec!["remove", TEMP]),
            (&[false, false, true], vec![TEMP, "promote", TEMP, OUTPUT]),
            (&[false, false, false], vec![TEMP]),
        ] {
            let mut io = Fixture::new(Stop::None, checks);
            assert_eq!(
                archive_daily_evm_checkpoints(&mut io, DAY).unwrap(),
                ["4", "4"]
            );
            let mut expected = vec![
                "dir", "list", "scan", "suffix", OUTPUT, "tar", "prepare", OUTPUT, OUTPUT,
            ];
            expected.extend(disposition);
            expected.extend(["mark", "mark"]);
            assert_eq!(io.calls, expected);
            assert!(io.regular.is_empty());
            assert_eq!(io.marks, ["first//TAR_COMPLETE", "second/TAR_COMPLETE"]);
            assert_eq!(
                io.words,
                [
                    "tar",
                    "--exclude=\"**/TAR_COMPLETE\"",
                    "-C",
                    "db home//checkpoint",
                    "-cf",
                    TEMP,
                    "4",
                    "4"
                ]
            );
        }
    }

    #[test]
    fn numeric_order_and_equal_height_identity_across_the_sort_switch() {
        for count in [20, 21, 100] {
            let mut io = Fixture::new(Stop::None, &[false, false, false]);
            io.rows = vec![entry("max", u64::MAX), entry("left", 2), entry("ten", 10)];
            io.rows.extend((0..count - 5).map(|_| entry("discard", 1)));
            io.rows.extend([entry("zero", 0), entry("right", 2)]);
            io.names = ["x/0", "x/2", "x/10", "x/18446744073709551615"]
                .map(str::to_owned)
                .into();
            assert_eq!(
                archive_daily_evm_checkpoints(&mut io, DAY).unwrap(),
                ["0", "2", "2", "10", "18446744073709551615"]
            );
            assert_eq!(
                io.marks,
                [
                    "zero/TAR_COMPLETE",
                    "left/TAR_COMPLETE",
                    "right/TAR_COMPLETE",
                    "ten/TAR_COMPLETE",
                    "max/TAR_COMPLETE"
                ]
            );
            assert_eq!(
                io.words[5],
                "/tmp/evm_state_checkpoints_0_18446744073709551615_23.tar"
            );
            assert_eq!(
                io.calls[4],
                "cham//data/daily_evm_checkpoints/20260228/0_18446744073709551615.tar"
            );
        }
    }
}
