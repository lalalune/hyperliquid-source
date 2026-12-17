//! Executed-byte comparison of the recorder setup with node #115's
//! constructor `0x51cf360`.
//!
//! `oracle.tsv` comes from interpreting `0x51cf360` with tools/x86_115.py
//! (packet research/work-items/RE-005-node115-bridge-request-mutation/
//! ledger-recorder-constructor/). It has 464 rows: all 128 combinations of
//! the seven writer flags in each of the three modes, the four rows with
//! both mode flags, and the other argument bytes and lookup results with
//! every writer on. Each row lists the eight recorder slots of the result,
//! in slot order, as `directory(aa1)/mode` or `-` for None. `(aa1)` marks a
//! writer that arrived intact with its byte +0xaa set to 1. Each row also
//! gives the shift byte and the block-time date word. The model derives the
//! same from the flags.
use std::collections::HashMap;

use bridge::finalized_withdrawal::{
    Clock, OutputMode, RecorderFlags, RecorderMode, RecordingLedger, MISC_EVENTS_SLOT,
    MODE_CONFLICT_PANIC, RECORDER_SLOTS,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-constructor/oracle.tsv"
);

fn table(text: &'static str) -> Vec<HashMap<&'static str, &'static str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| header.iter().copied().zip(line.split('\t')).collect())
        .collect()
}

fn flags(row: &HashMap<&str, &str>) -> RecorderFlags {
    let bit = |index: usize| row["writers"].as_bytes()[index] == b'1';
    let mode = row["mode_flags"].as_bytes();
    RecorderFlags {
        write_trades: bit(0),
        write_fills: bit(1),
        write_raw_book_diffs: bit(2),
        write_order_statuses: bit(3),
        write_misc_events: bit(4),
        write_hip3_oracle_updates: bit(5),
        write_system_and_core_writer_actions: bit(6),
        batch_by_block: mode[0] == b'b',
        stream_with_block_info: mode[1] == b's',
    }
}

fn knob<'a>(row: &HashMap<&str, &'a str>, name: &str) -> &'a str {
    row["knobs"]
        .split(';')
        .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
        .unwrap()
}

/// The lookup result the row gave `0x154aa00`'s stub.
fn replica(row: &HashMap<&str, &str>) -> Option<&'static str> {
    match knob(row, "replica") {
        "none" => None,
        "empty" => Some(""),
        "bucket" => Some("bucket-a"),
        other => panic!("replica {other}"),
    }
}

fn mode_text(mode: &OutputMode) -> &'static str {
    match mode {
        OutputMode::EventLine => "event",
        OutputMode::ByBlock => "buf(0,0x8,0)",
        OutputMode::Streaming => "block",
    }
}

/// The oracle's slot entry: `None` for `-`, else the directory and mode text.
fn slot(entry: &str) -> Option<(String, String)> {
    if entry == "-" {
        return None;
    }
    let (directory, mode) = entry
        .split_once("(aa1)/")
        .expect("intact writer with +0xaa = 1");
    Some((directory.to_owned(), mode.to_owned()))
}

fn panic_text(row: &HashMap<&str, &str>) -> Option<&'static str> {
    let text = row["outcome"].strip_prefix("panic:")?;
    let (message, location) = text.split_once('@').unwrap();
    assert_eq!(location, "node/src/aux.rs:262:13");
    Some(if message == MODE_CONFLICT_PANIC {
        MODE_CONFLICT_PANIC
    } else {
        "other panic"
    })
}

#[test]
fn recorder_slots_match_the_interpreted_constructor() {
    let rows = table(ORACLE);
    assert_eq!(rows.len(), 464);
    let (mut panics, mut checked) = (0, 0);
    for row in &rows {
        let model = flags(row).recorders();
        match panic_text(row) {
            Some(message) => {
                assert_eq!(model, Err(message), "{}", row["scenario"]);
                panics += 1;
                continue;
            }
            None => assert_eq!(row["outcome"], "ok", "{}", row["scenario"]),
        }
        let model = model.unwrap();
        let native: Vec<Option<(String, String)>> = row["slots"].split(';').map(slot).collect();
        assert_eq!(native.len(), RECORDER_SLOTS.len(), "{}", row["scenario"]);
        for (index, (native, model)) in native.iter().zip(model.iter()).enumerate() {
            let model = model
                .as_ref()
                .map(|(directory, mode)| (directory.clone(), mode_text(mode).to_owned()));
            assert_eq!(model, *native, "{} slot {index}", row["scenario"]);
            if let Some((directory, _)) = native {
                assert!(directory.starts_with(RECORDER_SLOTS[index]));
            }
        }
        checked += 1;
    }
    assert_eq!((panics, checked), (4, 460));
}

#[derive(Debug, PartialEq)]
struct Opened(String);

#[test]
fn recording_ledger_new_matches_the_misc_events_slot_and_shift() {
    let clock: fn() -> Clock = || [0; 12];
    for row in table(ORACLE) {
        let built = RecordingLedger::new(
            &flags(&row),
            replica(&row),
            |name| Opened(name.to_owned()),
            clock,
        );
        if let Some(message) = panic_text(&row) {
            assert_eq!(built.err(), Some(message), "{}", row["scenario"]);
            continue;
        }
        let ledger = built.unwrap();
        let native = slot(row["slots"].split(';').nth(MISC_EVENTS_SLOT).unwrap());
        let model = ledger.recorder.as_ref().map(|recorder| {
            let mode = match &recorder.mode {
                RecorderMode::EventLine => "event",
                RecorderMode::Buffer(records) if records.is_empty() => "buf(0,0x8,0)",
                RecorderMode::Buffer(_) => "filled",
                RecorderMode::BlockLine => "block",
            };
            (recorder.writer.0.clone(), mode.to_owned())
        });
        assert_eq!(model, native, "{}", row["scenario"]);
        let tail = row["tail"];
        assert!(tail.contains(";date=0;"), "{}", row["scenario"]);
        assert_eq!(ledger.block_time, None);
        assert_eq!(
            tail.rsplit_once("shift=").unwrap().1,
            ledger.shift.to_string(),
            "{}",
            row["scenario"]
        );
    }
}

#[test]
fn misc_events_rows_cover_every_mode_and_the_absent_recorder() {
    let mut seen: Vec<String> = table(ORACLE)
        .iter()
        .filter(|row| row["outcome"] == "ok")
        .map(|row| {
            row["slots"]
                .split(';')
                .nth(MISC_EVENTS_SLOT)
                .unwrap()
                .to_owned()
        })
        .collect();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen,
        [
            "-",
            "misc_events(aa1)/event",
            "misc_events_by_block(aa1)/buf(0,0x8,0)",
            "misc_events_streaming(aa1)/block",
        ]
    );
}
