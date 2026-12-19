//! Executed-byte comparison of `RecordingLedger` with node #115.
//!
//! `oracle.tsv` comes from interpreting the collector `0x51fb310` and the
//! recorder `0x51ca4e0` with tools/x86_115.py (packet
//! research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/).
//! Each row gives the sink arguments of one `0x54f2840` decision (users,
//! block time, hash, withdraw delta), the recorder state (the word at state
//! +0xf58, the mode, the block number, the block time and the shift byte) and
//! the two wall-clock readings. It records what the native code did: clock
//! reads, the event line or block line handed to a writer, the record
//! appended to the buffer, and which drops and releases ran. The model runs
//! on the same inputs.
use std::collections::HashMap;

use bridge::finalized_withdrawal::{
    vote_eth_finalized_withdrawal, BlockLine, Clock, EventsLine, ExchangeView, LedgerDelta,
    LedgerRecord, LedgerRecorder, LedgerSink, LineWriter, RecorderMode, RecordingLedger,
    WITHDRAW_DELTA_TAG,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/oracle.tsv"
);
const DELTAS: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/oracle.tsv"
);
/// The `decide` row in the `block_line_shift` state rerun with clock 2 set
/// to each reading of a grid: sub-second bounds, the last day(s) of every
/// year class 2000..2399 and the year limits. Only `local_time` differs.
const SWEEP: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/clock_sweep.tsv"
);
const NONE_WORD: &str = "0x8000000000000000";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn table(text: &'static str) -> Vec<HashMap<&'static str, &'static str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), header.len(), "{line}");
            header.iter().copied().zip(fields).collect()
        })
        .collect()
}

fn word(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

/// The withdraw delta from the 32 bytes `0x2c02dd0` writes.
fn delta(text: &str) -> LedgerDelta {
    let bytes: [u8; 32] = array(text);
    let lane = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    assert_eq!(lane(0), WITHDRAW_DELTA_TAG);
    LedgerDelta::Withdraw {
        usdc: f64::from_bits(lane(8)),
        nonce: lane(16),
        fee: f64::from_bits(lane(24)),
    }
}

/// The record lanes in the oracle's terms. Bytes 32..0xb0 of the delta and
/// record bytes 0xf4..0xf8 are never written by the native code.
fn lanes(record: &LedgerRecord) -> String {
    format!(
        "users={};len={};cap={};delta={};tail=unwritten;hash={};time={};pad=a5a5a5a5",
        hex(&record.users.concat()),
        record.users.len(),
        record.users.capacity(),
        hex(&record.delta.image_prefix()),
        hex(&record.hash),
        hex(&record.time)
    )
}

#[derive(Default)]
struct Lines {
    clocks: Vec<Clock>,
    event: Vec<String>,
    block: Vec<String>,
}

impl LineWriter for Lines {
    fn event_line(&mut self, now: &Clock, record: &LedgerRecord) {
        let reading = self.clocks.iter().position(|clock| clock == now).unwrap() + 1;
        self.event.push(format!(
            "now={};clock={reading};{}",
            hex(now),
            lanes(record)
        ));
    }

    fn block_line(&mut self, local_time: &Clock, line: &BlockLine<'_>) {
        assert_eq!(*local_time, line.local_time);
        self.block.push(format!(
            "local_time={};block_number={};block_time={};{}",
            hex(local_time),
            hex(&line.block_number.to_le_bytes()),
            hex(&line.block_time),
            lanes(line.record)
        ));
    }

    fn events_line(&mut self, _local_time: &Clock, _line: &EventsLine<'_>) {
        panic!("the recorder rows never drain");
    }

    fn flush(&mut self) {
        panic!("the recorder rows never flush");
    }
}

fn earlier(index: usize) -> LedgerRecord {
    LedgerRecord {
        users: vec![[0x10 + index as u8; 20]],
        delta: LedgerDelta::Withdraw {
            usdc: index as f64,
            nonce: index as u64,
            fee: 0.0,
        },
        hash: [0x10 + index as u8; 32],
        time: [0x10 + index as u8; 12],
    }
}

/// The mode column: a buffer holds `length` earlier records in a vector of
/// exactly `capacity`.
fn mode_of(text: &str) -> RecorderMode {
    match text {
        "event_line" => RecorderMode::EventLine,
        "block_line" => RecorderMode::BlockLine,
        buffer => {
            let (length, capacity) = buffer
                .strip_prefix("buffer:")
                .unwrap()
                .split_once('/')
                .unwrap();
            let mut records = Vec::with_capacity(capacity.parse().unwrap());
            records.extend((0..length.parse().unwrap()).map(earlier));
            RecorderMode::Buffer(records)
        }
    }
}

/// The model's outcome in the oracle's output columns.
fn model(row: &HashMap<&str, &str>) -> [String; 6] {
    let clocks: Vec<Clock> = row["clocks"].split(',').map(array::<12>).collect();
    let mode = mode_of(row["mode"]);
    let block_time: Clock = array(row["block_time"]);
    let mut reads = 0;
    let mut sink = RecordingLedger {
        recorder: (row["recorder"] != NONE_WORD).then(|| LedgerRecorder {
            writer: Lines {
                clocks: clocks.clone(),
                ..Lines::default()
            },
            mode: mode_of(row["mode"]),
        }),
        block_number: word(row["block_number"]),
        block_time: (block_time[..4] != [0; 4]).then_some(block_time),
        shift: word(row["shift"]) as u8,
        clock: || {
            reads += 1;
            clocks[reads - 1]
        },
    };
    let mut users = Vec::with_capacity(row["cap"].parse().unwrap());
    users.extend(
        unhex(row["users"])
            .chunks(20)
            .map(|user| <[u8; 20]>::try_from(user).unwrap()),
    );
    assert_eq!(users.len(), row["len"].parse::<usize>().unwrap());
    sink.record(
        users,
        &array(row["time"]),
        &array(row["hash"]),
        delta(row["delta"]),
    );
    let recorder = sink.recorder.take();
    drop(sink);
    let mut out = [
        reads.to_string(),
        "-".into(),
        "-".into(),
        "-".into(),
        String::new(),
        String::new(),
    ];
    let mut retained = false;
    if let Some(LedgerRecorder {
        writer,
        mode: after,
    }) = recorder
    {
        assert!(writer.event.len() + writer.block.len() <= 1);
        out[1] = writer.event.first().cloned().unwrap_or_else(|| "-".into());
        out[2] = writer.block.first().cloned().unwrap_or_else(|| "-".into());
        if let (RecorderMode::Buffer(before), RecorderMode::Buffer(records)) = (&mode, &after) {
            retained = records.len() == before.len() + 1;
            let kept = records[..before.len()] == before[..];
            out[3] = format!(
                "len={};grew={};kept={};{}",
                records.len(),
                if records.capacity() != before.capacity() {
                    "yes"
                } else {
                    "no"
                },
                if kept { "yes" } else { "no" },
                lanes(records.last().unwrap())
            );
        }
    }
    let capacity: usize = row["cap"].parse().unwrap();
    out[4] = if retained {
        "none".into()
    } else {
        format!("dealloc:users:{:#x}:0", 20 * capacity)
    };
    out[5] = match (reads, retained) {
        (0, _) => "delta",
        (_, true) => "none",
        _ => "record,delta",
    }
    .into();
    out
}

#[test]
fn model_matches_the_interpreted_collector_and_recorder() {
    let rows = table(ORACLE);
    assert_eq!(rows.len(), 140);
    let deltas: Vec<_> = table(DELTAS)
        .into_iter()
        .filter(|row| row["fn"] == "0x54f2840" && row["sink"] != "-")
        .collect();
    assert_eq!(deltas.len(), 7);
    let mut modes = HashMap::new();
    for row in &rows {
        // The sink arguments are those 0x54f2840 handed to slot 0x64ebc18.
        let source = deltas
            .iter()
            .find(|delta| delta["scenario"] == row["delta_row"])
            .unwrap();
        let sink = format!(
            "users={};len={};cap={};time={};hash={};delta={}",
            row["users"], row["len"], row["cap"], row["time"], row["hash"], row["delta"]
        );
        assert_eq!(source["sink"], sink);
        let expected = [
            "now_calls",
            "event_line",
            "block_line",
            "buffer",
            "releases",
            "drops",
        ]
        .map(|column| row[column].to_string());
        assert_eq!(
            model(row),
            expected,
            "{} {}",
            row["delta_row"],
            row["state"]
        );
        *modes
            .entry(row["mode"].split(':').next().unwrap())
            .or_insert(0) += 1;
    }
    assert_eq!(
        (modes["event_line"], modes["buffer"], modes["block_line"]),
        (28, 42, 70)
    );
}

#[test]
fn shifted_local_time_follows_the_clock_rows() {
    // Rows whose block line carries a shifted local_time: day, midnight,
    // leap day, day 366, leap second (kept and left) and the saturation to
    // 0x4679d0.
    let rows = table(ORACLE);
    let shifted: Vec<_> = rows
        .iter()
        .filter(|row| row["delta_row"] == "decide" && row["state"].starts_with("block_line_shift"))
        .collect();
    assert_eq!(shifted.len(), 8);
    for row in &shifted {
        assert_eq!(model(row)[2], row["block_line"], "{}", row["state"]);
    }
    // The sweep: the same row with clock 2 replaced. The native block line
    // differs from the base row only in local_time.
    let base = shifted
        .iter()
        .find(|row| row["state"] == "block_line_shift")
        .unwrap();
    let first = base["clocks"].split(',').next().unwrap();
    let rest = base["block_line"].split_once(';').unwrap().1;
    let sweep = table(SWEEP);
    let mut classes = HashMap::new();
    for case in &sweep {
        let clocks = format!("{first},{}", case["clock"]);
        let mut row: HashMap<&str, &str> = base.iter().map(|(k, v)| (*k, *v)).collect();
        row.insert("clocks", &clocks);
        let expected = format!("local_time={};{rest}", case["local_time"]);
        assert_eq!(model(&row)[2], expected, "{}", case["case"]);
        *classes
            .entry(case["case"].split(':').next().unwrap())
            .or_insert(0) += 1;
    }
    assert_eq!(
        (classes["subsec"], classes["year_class"], classes["limit"]),
        (136, 497, 20)
    );
}

#[test]
fn composed_with_the_action_body_the_recorder_receives_the_withdraw_record() {
    // The `decide` row of 0x54f2840: the action body hands its update to a
    // recording sink in event-line mode.
    let row = table(DELTAS)
        .into_iter()
        .find(|row| row["fn"] == "0x54f2840" && row["scenario"] == "decide")
        .unwrap();
    let fees: Vec<u64> = row["fees"]
        .split(',')
        .map(|fee| fee.parse().unwrap())
        .collect();
    let input: [u8; 88] = array(row["input"]);
    let image: [u8; 112] = array(row["image"]);
    let clock: Clock = [7; 12];
    let mut sink = RecordingLedger {
        recorder: Some(LedgerRecorder {
            writer: Lines {
                clocks: vec![clock],
                ..Lines::default()
            },
            mode: RecorderMode::EventLine,
        }),
        block_number: 0,
        block_time: None,
        shift: 0,
        clock: || clock,
    };
    let exchange = ExchangeView {
        perp_dex_withdraw_fees: &fees,
        time: array(row["time"]),
    };
    assert_eq!(
        vote_eth_finalized_withdrawal(&input, &exchange, |_| image, &mut sink),
        Ok(())
    );
    let lines = &sink.recorder.as_ref().unwrap().writer.event;
    let fields: HashMap<&str, &str> = row["sink"]
        .split(';')
        .map(|part| part.split_once('=').unwrap())
        .collect();
    assert_eq!(
        lines,
        &[format!(
            "now={};clock=1;users={};len=1;cap=1;delta={};tail=unwritten;hash={};time={};pad=a5a5a5a5",
            hex(&clock),
            fields["users"],
            fields["delta"],
            fields["hash"],
            fields["time"]
        )]
    );
}
