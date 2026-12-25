//! Exercise the same typed archive entry point and the established shlex
//! dependency. Never pass the resulting text to a shell.
#![forbid(unsafe_code)]
#![allow(dead_code)]

mod archive_marker;
mod daily_archive;
mod evm_checkpoint;
mod liner_date;
mod renderer;

use anyhow::Result;
use archive_marker::TAR_COMPLETE_MARKER;
use daily_archive::{DailyArchiveIo, DailyArchiveWarning, archive_daily_evm_checkpoints};
use evm_checkpoint::EvmCheckpointEntry;
use std::{collections::BTreeSet, fmt};

struct Fixture {
    root: String,
    database: &'static str,
    reached_runner: bool,
    marked: bool,
}

impl DailyArchiveIo for Fixture {
    type Error = anyhow::Error;

    fn cham_dir(&self) -> &String {
        &self.root
    }
    fn db_home(&self) -> impl fmt::Display {
        self.database
    }
    fn is_dir(&mut self, dir: &str) -> bool {
        assert_eq!(dir, "store/data/periodic_abci_state_statuses/20240229");
        true
    }
    fn error(&mut self, message: fmt::Arguments<'_>) -> Self::Error {
        anyhow::Error::msg(message.to_string())
    }
    fn status_paths(&mut self, dir: &str) -> Result<BTreeSet<String>> {
        Ok([format!("{dir}/7")].into())
    }
    fn scan_checkpoints(&mut self) -> Result<Vec<EvmCheckpointEntry>> {
        Ok(vec![EvmCheckpointEntry {
            dir: format!("{}/checkpoint/7", self.database),
            height: 7,
        }])
    }
    fn suffix(&mut self) -> u64 {
        3
    }
    fn is_file(&mut self, _: &str) -> bool {
        false
    }
    fn warn(&mut self, _: DailyArchiveWarning<'_>) {
        unreachable!()
    }
    fn run_tar(&mut self, words: &[&str]) -> Result<()> {
        let prepared = renderer::Prepared::from_words(words)?;
        assert_eq!(prepared.capture, None);
        let round_trip = shlex::split(&prepared.command).unwrap();
        assert_eq!(round_trip, words);
        assert_eq!(
            words,
            [
                "tar",
                "--exclude=\"**/TAR_COMPLETE\"",
                "-C",
                "db home's/checkpoint",
                "-cf",
                "/tmp/evm_state_checkpoints_7_7_3.tar",
                "7"
            ]
        );
        println!("joined {}", prepared.command);
        println!("decoded {round_trip:?}");
        self.reached_runner = true;
        Ok(())
    }
    fn ensure_parent(&mut self, target: &str) -> Result<()> {
        assert!(self.reached_runner);
        assert_eq!(target, "store/data/daily_evm_checkpoints/20240229/7_7.tar");
        Ok(())
    }
    fn remove_if_exists(&mut self, _: &str) -> Result<bool> {
        unreachable!()
    }
    fn promote(&mut self, _: &str, _: &str) -> Result<()> {
        unreachable!()
    }
    fn touch(&mut self, path: &str) -> Result<()> {
        assert_eq!(path, "db home's/checkpoint/7/TAR_COMPLETE");
        self.marked = true;
        Ok(())
    }
}

fn main() {
    let date = chrono::NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
    let mut io = Fixture {
        root: "store".into(),
        database: "db home's",
        reached_runner: false,
        marked: false,
    };
    assert_eq!(
        archive_daily_evm_checkpoints(&mut io, liner_date::Day(date)).unwrap(),
        ["7"]
    );
    assert!(io.reached_runner && io.marked);
    io.database = "db\0home";
    io.reached_runner = false;
    io.marked = false;
    let err = archive_daily_evm_checkpoints(&mut io, liner_date::Day(date)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot shell-quote string containing nul byte"
    );
    assert!(!io.reached_runner && !io.marked);
    println!("NUL input rejected before the runner and markers");
}
