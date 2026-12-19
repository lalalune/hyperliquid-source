//! Executed-byte comparison of the freeze-block flush with node #115.
//!
//! `oracle.tsv` (packet
//! research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync/)
//! comes from interpreting with tools/x86_115.py. Unit `drain` runs the drain
//! `0x51fd0d0` with three helpers as target code: the lazy writer `0x14c3950`,
//! the buffer flush `0x1533e80` and the io::Error drop `0x14c4d00`. Unit
//! `flush` runs `0x1533e80` alone. Both use scripted results of the `write`
//! import. The harness buffer holds the bytes 0, 1, 2, ..., so the first byte
//! of a write is its offset into the pending bytes.
//!
//! The model is `RecordingLedger::end_block` with a recorder whose stream is a
//! path and an optional std `BufWriter` over a scripted file. The stream opens
//! on first use for append and create with a 0x4000-byte buffer. Both sides are
//! reduced to what the file system would see: the line, the open, each write,
//! the dropped error, a panic, and the buffer left behind.
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::panic::{self, AssertUnwindSafe};
use std::rc::Rc;

use bridge::finalized_withdrawal::{
    BlockLine, Clock, EventsLine, LedgerRecord, LedgerRecorder, LineWriter, RecorderMode,
    RecordingLedger,
};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/ledger-writer-sync/oracle.tsv"
);
/// The harness stream's path (`PATH` in verify.py).
const PATH: &str = "synthetic/data/20261217";
/// Bytes pending in the drain rows' open stream.
const PENDING: u8 = 23;
/// The buffer `0x14c3950` allocates and stores as the capacity (`0x14c3a05`, `0x14c3a20`).
const CAPACITY: usize = 0x4000;
/// The static error `0x1533e80` returns for a zero write: `SimpleMessage` at
/// `0x63fd680` (kind byte 0x17) with this text (`verify.py` pins both).
const WRITE_ZERO: (&str, &str) = (
    "simple_message@0x63fd680",
    "failed to write the buffered data",
);
const CLOCK: Clock = [7; 12];
const BLOCK_TIME: Clock = [1; 12];

type Log = Rc<RefCell<Vec<String>>>;
type Row = HashMap<&'static str, &'static str>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rows(unit: &str) -> Vec<Row> {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let rows: Vec<Row> = lines
        .map(|line| header.iter().copied().zip(line.split('\t')).collect())
        .filter(|row: &Row| row["unit"] == unit)
        .collect();
    assert!(!rows.is_empty(), "no {unit} rows");
    rows
}

fn setup(row: &Row) -> HashMap<&'static str, &'static str> {
    row["setup"]
        .split(';')
        .map(|field| field.split_once('=').unwrap())
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Wrote(usize),
    Errno(i32),
}

fn steps(text: &str) -> Vec<Step> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|step| match step.strip_prefix("errno") {
            Some(code) => Step::Errno(code.parse().unwrap()),
            None => Step::Wrote(step.parse().unwrap()),
        })
        .collect()
}

/// A file that answers each write with the next scripted step.
struct Scripted {
    fd: i32,
    steps: Vec<Step>,
    log: Log,
}

impl Write for Scripted {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        assert!(!self.steps.is_empty(), "unscripted write");
        let (shown, result) = match self.steps.remove(0) {
            Step::Wrote(count) => {
                assert!(count <= data.len());
                (count.to_string(), Ok(count))
            }
            Step::Errno(code) => (
                format!("-1/errno{code}"),
                Err(io::Error::from_raw_os_error(code)),
            ),
        };
        self.log.borrow_mut().push(format!(
            "write({},+{},{})->{shown}",
            self.fd,
            data[0],
            data.len()
        ));
        result
    }

    /// `File::flush` does nothing.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// std's unix `OpenOptions` bytes as `0x14c3950` stages them at rsp+8:
/// custom_flags, mode, then read, write, append, truncate, create, create_new.
fn options(append: bool, create: bool, mode: u32) -> String {
    let mut bytes = Vec::from(0i32.to_le_bytes());
    bytes.extend(mode.to_le_bytes());
    bytes.extend([0, 0, u8::from(append), 0, u8::from(create), 0]);
    hex(&bytes)
}

fn pending(length: u8, fd: i32, script: Vec<Step>, log: &Log) -> BufWriter<Scripted> {
    let file = Scripted {
        fd,
        steps: script,
        log: Rc::clone(log),
    };
    let mut writer = BufWriter::with_capacity(CAPACITY, file);
    writer.write_all(&(0..length).collect::<Vec<u8>>()).unwrap();
    writer
}

/// The stream at writer +0x48: the path and the lazily opened buffered file.
struct Stream {
    path: String,
    writer: Option<BufWriter<Scripted>>,
}

/// Recorder +0x798's writer: its stream, the open result and the writes the
/// harness scripts for a file opened during the flush.
struct Recorder {
    stream: Option<Stream>,
    opened: Option<Result<i32, i32>>,
    steps: Vec<Step>,
    log: Log,
}

impl LineWriter for Recorder {
    fn event_line(&mut self, _now: &Clock, _record: &LedgerRecord) {
        panic!("the drain writes no event line");
    }

    fn block_line(&mut self, _local_time: &Clock, _line: &BlockLine<'_>) {
        panic!("the drain writes no block line");
    }

    fn events_line(&mut self, _local_time: &Clock, line: &EventsLine<'_>) {
        assert!(line.events.is_empty());
        self.log.borrow_mut().push("line".into());
    }

    fn flush(&mut self) {
        let Some(stream) = self.stream.as_mut() else {
            return;
        };
        if stream.writer.is_none() {
            self.log.borrow_mut().push(format!(
                "open({},'{}')",
                options(true, true, 0o666),
                stream.path
            ));
            let fd = match self.opened.expect("the harness scripts no open") {
                Ok(fd) => fd,
                Err(code) => panic!("{}: {}", stream.path, io::Error::from_raw_os_error(code)),
            };
            let file = Scripted {
                fd,
                steps: std::mem::take(&mut self.steps),
                log: Rc::clone(&self.log),
            };
            stream.writer = Some(BufWriter::with_capacity(CAPACITY, file));
        }
        if let Err(error) = stream.writer.as_mut().unwrap().flush() {
            drop(error);
            self.log.borrow_mut().push("error_drop".into());
        }
    }
}

fn state(stream: Option<&Stream>) -> String {
    match stream {
        None => "stream=none".into(),
        Some(Stream { writer: None, .. }) => "writer=none".into(),
        Some(Stream {
            writer: Some(writer),
            ..
        }) => format!(
            "writer=cap{:#x}/len{}/head{}/fd{}",
            writer.capacity(),
            writer.buffer().len(),
            writer
                .buffer()
                .first()
                .map_or("-".to_string(), u8::to_string),
            writer.get_ref().fd
        ),
    }
}

/// Take a stream apart without the flush std's `BufWriter` runs when dropped.
fn discard(stream: Option<Stream>) {
    if let Some(Stream {
        writer: Some(writer),
        ..
    }) = stream
    {
        let _ = writer.into_parts();
    }
}

/// The oracle's calls reduced to the model's terms. Entries of the interpreted
/// helpers, the path clone, the buffer allocation, the old writer's drop, the
/// retried-error drop and the buffer move are harness detail.
fn observed(calls: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for call in calls.split(';') {
        if call == "clock" {
            seen.push("clock".into());
        } else if call == "line_writer(0x4e3d4a0,self+0x798)" {
            seen.push("line".into());
        } else if call.starts_with("line_writer(") {
            panic!("another recorder wrote a line: {call}");
        } else if let Some(rest) = call.strip_prefix("open(options=") {
            let (options, path) = rest.split_once(",path=").unwrap();
            seen.push(format!(
                "open({options},'{}')",
                path.split('\'').nth(1).unwrap()
            ));
        } else if let Some(rest) = call.strip_prefix("write(fd=") {
            let parts: Vec<&str> = rest.splitn(4, ',').collect();
            let offset = parts[1]
                .split_once("+0x")
                .map_or(0, |(_, at)| usize::from_str_radix(at, 16).unwrap());
            let (panicked, result) = parts[3].split_once(")->").unwrap();
            assert_eq!(panicked, "panicked=1", "{call}");
            seen.push(format!(
                "write({},+{offset},{})->{result}",
                parts[0], parts[2]
            ));
        } else if call.starts_with("error_drop(") {
            seen.push("error_drop".into());
        } else if let Some(rest) = call.strip_prefix("panic(") {
            assert!(rest.ends_with(",base/src/liner.rs:75:29)"), "{call}");
            let error = rest
                .split(',')
                .find(|part| part.starts_with("os("))
                .unwrap();
            seen.push(format!("panic({})", error.split(' ').next().unwrap()));
        }
    }
    seen
}

/// The oracle's stream state reduced to the model's terms.
fn after(text: &str) -> String {
    let writer = match text.rsplit_once(";writer=") {
        None if text == "stream=none" => return text.into(),
        None => panic!("after {text}"),
        Some((_, "none")) => return "writer=none".into(),
        Some((_, writer)) => writer,
    };
    let parts: Vec<&str> = writer.split('/').collect();
    assert_eq!(parts[4], "panicked0", "{text}");
    let fd = i32::from_str_radix(parts[5].trim_start_matches("fd0x"), 16).unwrap();
    format!("writer={}/{}/{}/fd{fd}", parts[0], parts[2], parts[3])
}

fn expected(row: &Row) -> (String, Vec<String>, String) {
    (
        row["returned"].to_string(),
        observed(row["calls"]),
        after(row["after"]),
    )
}

/// `0x1533e80` alone: the model is std's `BufWriter::flush` over the scripted file.
fn flush_model(setup: &HashMap<&str, &str>) -> (String, Vec<String>, String) {
    let log = Log::default();
    let mut writer = pending(
        setup["len"].parse().unwrap(),
        42,
        steps(setup["writes"]),
        &log,
    );
    let returned = match writer.flush() {
        Ok(()) => "ok".to_string(),
        Err(error) if error.kind() == ErrorKind::WriteZero && error.to_string() == WRITE_ZERO.1 => {
            WRITE_ZERO.0.to_string()
        }
        Err(error) => format!("os({})", error.raw_os_error().unwrap()),
    };
    assert!(writer.get_ref().steps.is_empty(), "unused scripted writes");
    let stream = Stream {
        path: PATH.into(),
        writer: Some(writer),
    };
    let calls = log.borrow().clone();
    let shown = state(Some(&stream));
    discard(Some(stream));
    (returned, calls, shown)
}

/// The drain row through `RecordingLedger::end_block`.
fn drain_model(setup: &HashMap<&str, &str>, freeze: bool) -> (String, Vec<String>, String) {
    let log = Log::default();
    let script = steps(setup["writes"]);
    let (stream, later) = match setup["stream"] {
        "none" => (None, script),
        "unopened" => (
            Some(Stream {
                path: PATH.into(),
                writer: None,
            }),
            script,
        ),
        "pending" => (
            Some(Stream {
                path: PATH.into(),
                writer: Some(pending(PENDING, 42, script, &log)),
            }),
            Vec::new(),
        ),
        other => panic!("stream {other}"),
    };
    let opened = match setup["open"] {
        "-" => None,
        text => Some(match text.strip_prefix("ok") {
            Some(fd) => Ok(fd.parse().unwrap()),
            None => Err(text.strip_prefix("errno").unwrap().parse().unwrap()),
        }),
    };
    let writer = Recorder {
        stream,
        opened,
        steps: later,
        log: Rc::clone(&log),
    };
    let mode = match setup["mode"] {
        "empty" => RecorderMode::Buffer(Vec::new()),
        "event_line" => RecorderMode::EventLine,
        "block_line" => RecorderMode::BlockLine,
        other => panic!("mode {other}"),
    };
    let (recorder, spare) = if setup["recorder"] == "0x8000000000000000" {
        (None, Some(writer))
    } else {
        (Some(LedgerRecorder { writer, mode }), None)
    };
    let reads = Rc::clone(&log);
    let mut sink = RecordingLedger {
        recorder,
        block_number: 0x0123_4567_89ab_cdef,
        block_time: (setup["block_time"] == "some").then_some(BLOCK_TIME),
        shift: setup["shift"].parse().unwrap(),
        clock: move || {
            reads.borrow_mut().push("clock".into());
            CLOCK
        },
    };
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| sink.end_block(freeze)));
    let returned = match outcome {
        Ok(()) => "ret",
        Err(payload) => {
            let code = match opened {
                Some(Err(code)) => code,
                _ => panic::resume_unwind(payload),
            };
            let message = payload.downcast_ref::<String>().unwrap();
            assert_eq!(
                *message,
                format!("{PATH}: {}", io::Error::from_raw_os_error(code))
            );
            log.borrow_mut().push(format!("panic(os({code}))"));
            "diverged"
        }
    };
    let writer = sink
        .recorder
        .as_ref()
        .map(|recorder| &recorder.writer)
        .or(spare.as_ref())
        .unwrap();
    let calls = log.borrow().clone();
    let shown = state(writer.stream.as_ref());
    discard(
        sink.recorder
            .take()
            .and_then(|recorder| recorder.writer.stream),
    );
    discard(spare.and_then(|writer| writer.stream));
    (returned.into(), calls, shown)
}

#[test]
fn std_buffered_flush_matches_the_interpreted_0x1533e80() {
    let rows = rows("flush");
    for row in &rows {
        assert_eq!(
            flush_model(&setup(row)),
            expected(row),
            "{}",
            row["scenario"]
        );
    }
    assert_eq!(rows.len(), 10);
}

#[test]
fn end_block_matches_the_interpreted_drain_flush() {
    let rows = rows("drain");
    for row in &rows {
        let setup = setup(row);
        let model = drain_model(&setup, setup["flag"] == "1");
        assert_eq!(model, expected(row), "{}", row["scenario"]);
    }
    assert_eq!(rows.len(), 15);
    // The rows cover the flag with the shift byte set and with no block
    // time in every mode, so neither input can be confused with the mode.
    for (block_time, shift, mode) in [
        ("none", "0", "empty"),
        ("none", "0", "event_line"),
        ("none", "0", "block_line"),
        ("some", "1", "empty"),
        ("some", "1", "event_line"),
    ] {
        assert!(
            rows.iter().map(setup).any(|setup| setup["flag"] == "1"
                && setup["block_time"] == block_time
                && setup["shift"] == shift
                && setup["mode"] == mode),
            "no flagged row with block_time={block_time}, shift={shift}, mode={mode}"
        );
    }
}

#[test]
fn the_comparison_rejects_divergent_models() {
    // A flush that trusts one write call and always empties the buffer.
    let naive = |setup: &HashMap<&str, &str>| {
        let length: usize = setup["len"].parse().unwrap();
        let script = steps(setup["writes"]);
        let mut calls = Vec::new();
        let returned = match script.first() {
            None => "ok".to_string(),
            Some(Step::Wrote(count)) => {
                calls.push(format!("write(42,+0,{length})->{count}"));
                "ok".to_string()
            }
            Some(Step::Errno(code)) => {
                calls.push(format!("write(42,+0,{length})->-1/errno{code}"));
                format!("os({code})")
            }
        };
        (
            returned,
            calls,
            "writer=cap0x4000/len0/head-/fd42".to_string(),
        )
    };
    let differing: Vec<&str> = rows("flush")
        .iter()
        .filter(|row| naive(&setup(row)) != expected(row))
        .map(|row| row["scenario"])
        .collect();
    for scenario in [
        "short_then_rest",
        "eintr_then_full",
        "zero_first",
        "short_then_zero",
        "eio_first",
    ] {
        assert!(
            differing.contains(&scenario),
            "{scenario} does not reject the naive flush"
        );
    }
    // Other open options than append and create with mode 0o666.
    let opened = observed(
        rows("drain")
            .iter()
            .find(|row| row["scenario"] == "flag1_unopened")
            .unwrap()["calls"],
    );
    let open = format!("open({},'{PATH}')", options(true, true, 0o666));
    assert!(opened.contains(&open));
    for (append, create, mode) in [
        (true, false, 0o666),
        (false, true, 0o666),
        (true, true, 0o644),
    ] {
        let other = format!("open({},'{PATH}')", options(append, create, mode));
        assert!(!opened.contains(&other));
    }
    // Flushing without the freeze flag (a write the target never made panics
    // in the scripted file), or skipping a flagged flush.
    for (scenario, freeze) in [
        ("flag0_pending", true),
        ("flag1_pending", false),
        ("flag1_event_line_mode", false),
    ] {
        let row = rows("drain")
            .into_iter()
            .find(|row| row["scenario"] == scenario)
            .unwrap();
        let model = panic::catch_unwind(AssertUnwindSafe(|| drain_model(&setup(&row), freeze)));
        assert!(
            model.map_or(true, |model| model != expected(&row)),
            "{scenario}"
        );
    }
    // A tampered row: the remainder after a short then zero write.
    let row = rows("drain")
        .into_iter()
        .find(|row| row["scenario"] == "flag1_short_then_zero")
        .unwrap();
    let mut tampered = expected(&row);
    tampered.2 = tampered.2.replace("len13", "len0");
    assert_ne!(drain_model(&setup(&row), true), tampered);
}
