//! Executed-byte comparison of `RecordingLedger::drain_block` with node #115.
//!
//! `oracle.tsv` comes from interpreting the end-of-block drain `0x51fd0d0`
//! with tools/x86_115.py (packet
//! research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain/).
//! In each scenario the collector `0x51fb310` first buffers the seven
//! `0x54f2840` decision rows (mode `buffer`), or the recorder starts in the
//! listed mode. The drain then runs on that memory. The rows record the drain's
//! clock reads, the line handed to `0x4e3d4a0`, the vector left behind, the
//! record drops and the releases. The model runs the same steps.
use std::cell::Cell;
use std::collections::HashMap;

use bridge::finalized_withdrawal::{
    BlockLine, Clock, EventsLine, LedgerDelta, LedgerRecord, LedgerRecorder, LedgerSink,
    LineWriter, RecorderMode, RecordingLedger,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain/oracle.tsv"
);
const DELTAS: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/oracle.tsv"
);
/// Native size of one buffered record: the drain frees `cap * 0xf8`
/// (`0x51fe0d9`) and drops each record at a 0xf8 stride (`0x51fe0b6`).
const RECORD_SIZE: usize = 0xf8;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn table(text: &'static str) -> Vec<HashMap<&'static str, &'static str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| header.iter().copied().zip(line.split('\t')).collect())
        .collect()
}

fn delta(text: &str) -> LedgerDelta {
    let bytes: [u8; 32] = array(text);
    let lane = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    LedgerDelta::Withdraw {
        usdc: f64::from_bits(lane(8)),
        nonce: lane(16),
        fee: f64::from_bits(lane(24)),
    }
}

/// The drained writer: it keeps each events line in the oracle's terms.
#[derive(Default)]
struct Drained {
    lines: Vec<String>,
}

impl LineWriter for Drained {
    fn event_line(&mut self, _now: &Clock, _record: &LedgerRecord) {
        panic!("buffer mode writes no event line");
    }

    fn block_line(&mut self, _local_time: &Clock, _line: &BlockLine<'_>) {
        panic!("buffer mode writes no block line");
    }

    fn events_line(&mut self, local_time: &Clock, line: &EventsLine<'_>) {
        assert_eq!(*local_time, line.local_time);
        let mut text = format!(
            "local_time={};block_number={};block_time={};events={}",
            hex(local_time),
            hex(&line.block_number.to_le_bytes()),
            hex(&line.block_time),
            line.events.len()
        );
        for record in line.events {
            text += &format!(
                "|users={};len={};cap={};delta={};hash={};time={}",
                hex(&record.users.concat()),
                record.users.len(),
                record.users.capacity(),
                hex(&record.delta.image_prefix()),
                hex(&record.hash),
                hex(&record.time)
            );
        }
        self.lines.push(text);
    }

    fn flush(&mut self) {
        panic!("drain_block does not flush");
    }
}

fn mode_of(text: &str) -> RecorderMode {
    match text {
        "buffer" | "empty" => RecorderMode::Buffer(Vec::new()),
        "event_line" => RecorderMode::EventLine,
        "block_line" => RecorderMode::BlockLine,
        other => panic!("mode {other}"),
    }
}

/// Fill (in buffer mode), drain, and render the oracle's output columns.
fn model(row: &HashMap<&str, &str>, sources: &[HashMap<&str, &str>]) -> [String; 7] {
    let clock: Clock = array(row["clock"]);
    let block_time: Clock = array(row["block_time"]);
    let reads = Cell::new(0);
    let mut sink = RecordingLedger {
        recorder: Some(LedgerRecorder {
            writer: Drained::default(),
            mode: mode_of(row["mode"]),
        }),
        block_number: 0x0123_4567_89ab_cdef,
        block_time: (block_time[..4] != [0; 4]).then_some(block_time),
        shift: row["shift"].parse().unwrap(),
        clock: || {
            reads.set(reads.get() + 1);
            clock
        },
    };
    let mut fill = 0;
    if row["mode"] == "buffer" {
        for source in sources {
            let fields: HashMap<&str, &str> = source["sink"]
                .split(';')
                .map(|part| part.split_once('=').unwrap())
                .collect();
            let mut users = Vec::with_capacity(fields["cap"].parse().unwrap());
            let bytes: Vec<u8> = (0..fields["users"].len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&fields["users"][at..at + 2], 16).unwrap())
                .collect();
            users.extend(
                bytes
                    .chunks(20)
                    .map(|user| <[u8; 20]>::try_from(user).unwrap()),
            );
            sink.record(
                users,
                &array(fields["time"]),
                &array(fields["hash"]),
                delta(fields["delta"]),
            );
            fill += 1;
        }
    }
    let capacity = match &sink.recorder.as_ref().unwrap().mode {
        RecorderMode::Buffer(records) => records.capacity(),
        _ => 0,
    };
    let users_caps: Vec<usize> = match &sink.recorder.as_ref().unwrap().mode {
        RecorderMode::Buffer(records) => records.iter().map(|r| r.users.capacity()).collect(),
        _ => Vec::new(),
    };
    // A None recorder word: the drain skips it and leaves its memory as is.
    let parked = (row["recorder"] == "0x8000000000000000").then(|| sink.recorder.take().unwrap());
    reads.set(0);
    sink.drain_block();
    let now_calls = reads.get();
    if let Some(recorder) = parked {
        sink.recorder = Some(recorder);
    }
    let recorder = sink.recorder.take().unwrap();
    let drained = recorder.writer.lines.len();
    assert!(drained <= 1);
    let line = recorder
        .writer
        .lines
        .first()
        .map_or("-".to_string(), |line| {
            let (head, events) = line
                .split_once('|')
                .map_or((line.as_str(), ""), |(h, e)| (h, e));
            let tail = if events.is_empty() {
                String::new()
            } else {
                format!("|{events}")
            };
            format!("{head};cap={capacity}{tail}")
        });
    let events = line.matches("|users=").count();
    let after = match &recorder.mode {
        RecorderMode::Buffer(records) => format!(
            "cap={};len={};ptr={}",
            records.capacity(),
            records.len(),
            if records.capacity() == 0 {
                "dangling"
            } else {
                "buffer"
            }
        ),
        RecorderMode::EventLine => "mode=0x8000000000000000".into(),
        RecorderMode::BlockLine => "mode=0x8000000000000002".into(),
    };
    let mut releases: Vec<String> = users_caps[..events]
        .iter()
        .enumerate()
        .map(|(index, cap)| format!("dealloc:users#{index}:{:#x}:0", 20 * cap))
        .collect();
    if drained == 1 && capacity > 0 {
        releases.push(format!("dealloc:buffer:{:#x}:0", capacity * RECORD_SIZE));
    }
    [
        fill.to_string(),
        now_calls.to_string(),
        if drained == 1 {
            "0x4e3d4a0@+0x798".into()
        } else {
            "none".into()
        },
        line,
        after,
        format!("record_drop_calls={events};other=none"),
        if releases.is_empty() {
            "none".into()
        } else {
            releases.join(";")
        },
    ]
}

#[test]
fn drain_block_matches_the_interpreted_drain() {
    let rows = table(ORACLE);
    assert_eq!(rows.len(), 12);
    let sources: Vec<_> = table(DELTAS)
        .into_iter()
        .filter(|row| row["fn"] == "0x54f2840" && row["sink"] != "-")
        .collect();
    assert_eq!(sources.len(), 7);
    let mut compared = 0;
    for row in &rows {
        // all_buffered also drains the seven other recorders, which this
        // model does not cover; verify.py records their layout.
        if row["scenario"] == "all_buffered" {
            continue;
        }
        let expected = [
            "fill",
            "now_calls",
            "writers",
            "line",
            "after",
            "drops",
            "releases",
        ]
        .map(|column| row[column].to_string());
        assert_eq!(model(row, &sources), expected, "{}", row["scenario"]);
        compared += 1;
    }
    assert_eq!(compared, 11);
}

#[test]
fn drained_records_are_the_collector_rows_in_order() {
    // The drained line of the plain scenario carries the seven sink
    // arguments of 0x54f2840, in the order the collector buffered them.
    let rows = table(ORACLE);
    let row = rows
        .iter()
        .find(|row| row["scenario"] == "drained")
        .unwrap();
    let events: Vec<&str> = row["line"].split('|').skip(1).collect();
    let sources: Vec<_> = table(DELTAS)
        .into_iter()
        .filter(|row| row["fn"] == "0x54f2840" && row["sink"] != "-")
        .collect();
    assert_eq!(events.len(), sources.len());
    for (event, source) in events.iter().zip(&sources) {
        let fields: HashMap<&str, &str> = source["sink"]
            .split(';')
            .map(|part| part.split_once('=').unwrap())
            .collect();
        assert_eq!(
            *event,
            format!(
                "users={};len={};cap={};delta={};hash={};time={}",
                fields["users"],
                fields["len"],
                fields["cap"],
                fields["delta"],
                fields["hash"],
                fields["time"]
            )
        );
    }
}
