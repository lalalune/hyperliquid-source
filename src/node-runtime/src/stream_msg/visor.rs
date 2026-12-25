//! Node-side state publication at 0x5a39630 in node #115.
use chrono::NaiveDateTime;
use node115_base::{
    daily_liner::DailyLiner, record_writer::ensure_dirs, registration::generated_name,
};
use serde::Serialize;
use std::{fs, io, process::Command, time::Duration};

mod read;
pub use read::{SlowAbciReader, VisorStateInput};
const READ_NAME: &str = "get_visor_state";

/// Both JSON serializers (0x51adf60 and 0x51addb0) emit these fields in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VisorAbciState {
    pub hardfork_version: u64,
    pub initial_height: u64,
    pub height: u64,
    pub scheduled_freeze_height: Option<u64>,
    pub consensus_time: NaiveDateTime,
    pub wall_clock_time: NaiveDateTime,
}

/// The snapshot without the hourly line, as 0x5942b40 writes it.
///
/// 0x5942870 chooses rmp only for the exact ten-byte abci_state name.
///
/// # Errors
/// If the staging file or the move fails. The staging file is then removed.
pub fn write_visor_snapshot(
    home: &str,
    state: &VisorAbciState,
    clock: impl FnOnce() -> NaiveDateTime,
    draw: impl FnOnce() -> u32,
) -> io::Result<()> {
    let path = format!("{home}/hyperliquid_data/visor_abci_state.json");
    let bytes = serde_json::to_vec_pretty(state)?;
    ensure_dirs(&path).map_err(io::Error::other)?;
    let name = generated_name(draw(), clock());
    let mut tmp = format!("{home}/tmp/fu_write_string_to_file_tmp/{name}");
    if ensure_dirs(&tmp).is_err() {
        let fallback = format!("/tmp/{tmp}");
        if ensure_dirs(&fallback).is_ok() {
            tmp = fallback;
        }
    }
    fs::write(&tmp, bytes)?;
    let moved = (|| -> io::Result<()> {
        ensure_dirs(&path).map_err(io::Error::other)?;
        fs::metadata(&tmp)?;
        // Preserve move semantics with literal paths. The target's shell
        // dispatch and diagnostic output file remain outside this boundary.
        let output = Command::new("mv").args(["--", &tmp, &path]).output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "mv {tmp}: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    })();
    if moved.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    moved
}

/// One rolling snapshot and the hourly history owned by the node.
/// The caller supplies the resolved home, UTC clock and random word source.
pub struct VisorStatePublisher<C, D> {
    home: String,
    history: DailyLiner,
    clock: C,
    draw: D,
}

impl<C: FnMut() -> NaiveDateTime, D: FnMut() -> u32> VisorStatePublisher<C, D> {
    pub fn open(home: &str, mut clock: C, mut draw: D) -> Self {
        let history = DailyLiner::open(home, "visor_abci_states", &mut clock, &mut draw)
            .into_hourly(&clock());
        Self {
            home: home.to_owned(),
            history,
            clock,
            draw,
        }
    }

    /// The timestamp selecting the hourly file is sampled after the move.
    ///
    /// # Panics
    /// On a snapshot error (node/src/node.rs:914:42) or initial log open failure.
    pub fn publish(&mut self, state: &VisorAbciState) -> NaiveDateTime {
        write_visor_snapshot(&self.home, state, &mut self.clock, &mut self.draw).unwrap();
        let now = (self.clock)();
        self.history
            .write_line(&now, |line| serde_json::to_writer(line, &(now, state)));
        now
    }

    /// 0x5a396c4 obtains a complete value before any filesystem operations.
    pub fn publish_current<T>(
        &mut self,
        runner: &SlowAbciReader<T>,
        project: impl FnOnce(&T) -> VisorStateInput,
    ) -> NaiveDateTime {
        let state = runner.get_visor_state(project, &mut self.clock);
        self.publish(&state)
    }

    /// Request the first snapshot immediately. Each complete publication
    /// is followed by a relative wait, including retries for interrupted sleep.
    pub fn run(&mut self, mut observe: impl FnMut(&str) -> VisorAbciState) -> ! {
        loop {
            let state = observe(READ_NAME);
            self.publish(&state);
            std::thread::sleep(Duration::from_secs(5));
        }
    }
}
