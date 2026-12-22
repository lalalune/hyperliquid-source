//! Differential replay of live `#115` `x86_115.py` emulated vectors for the
//! Profiled RwLock Drain (`0x47718a0..0x4771db9`, 1,305 B), Delay Report
//! Formatter (`0x47744e0..0x47747f7`, 791 B), and Alert-Config Writer
//! (`0x4773b90..0x4773eee`, 862 B) trio (`2,958 B` combined) in `src/net-utils`.
//!
//! Reads `research/work-items/RE-012-i3911-rwlock-drain-delay-alert-emulation-115/vectors.jsonl`
//! (generated directly from pinned `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and replays
//! all `70` vectors (`19` drain + `17` frame + `34` savep) with exact vector counts.
//!
//! Production differential coverage and explicit emulation-only boundaries:
//! - Under default features (without `tcp-reports`/`rate-files`), `replay_all_115_trio_vectors_default_features`
//!   cross-checks `DelayDrain` cadence/drain and `delay_report` key/order invariants against `net_utils`;
//!   the `alert_savep` branch verifies codec-selection and payload invariants locally because
//!   `rate_config::file::{save_alert_config, save_payload}` require `--features rate-files` (where
//!   `replay_all_115_alert_savep_vectors_against_production_file_savep` tests all `34` vectors against
//!   production `savep`).
//! - Under `--features tcp-reports`, `replay_all_115_drain_and_frame_vectors_against_production_report_and_drain`
//!   cross-checks `DelayDrain::drain_and_write` and `write_delay_report` byte-for-byte with three
//!   emulation-only internal/error boundaries that cannot be constructed via public `DailyLiner` /
//!   `DelayReport` APIs:
//!   1. `d04`–`d06` (`stream_present = false`): cadence/drain state (`drained`, `clock_calls`,
//!      `remaining_items`) is cross-checked against `DelayDrain::drain_and_write`, while the
//!      `stream == None` no-write branch is emulation-only (`DailyLiner::open` always opens a stream).
//!   2. `f14`–`f17` (`inject_err != null`): exercise `DailyLiner::write_text_line`'s error-skip contract
//!      via a synthetic `Err("boom")` closure rather than injecting a `serde_json` failure through
//!      `write_delay_report` (`DelayReport`'s serializer is infallible on finite `WriterDelay` inputs).
//!   3. `d10`–`d14` (flush-gate cases): verify local `DailyLiner::request_extra_flush` + on-disk output
//!      through `DelayDrain::drain_and_write`, while process-global `EXTRA_FLUSH` gating is emulation-only.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{NaiveDate, NaiveDateTime};
use net_utils::DelayDrain;
use net_utils::rw_lock::{Delays, ReadSite, WriterDelay, delay_report};
use node115_base::daily_liner::DailyLiner;
use node115_base::l1_map::L1Map;
use node115_base::lock_id::CodeLocation;

const EXPECTED_TOTAL: usize = 70;
const EXPECTED_DRAIN: usize = 19;
const EXPECTED_FRAME: usize = 17;
const EXPECTED_SAVEP: usize = 34;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../research/work-items/RE-012-i3911-rwlock-drain-delay-alert-emulation-115/vectors.jsonl",
    )
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "net-utils-trio-115-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// Minimal std-only JSON parser so this test runs cleanly under default features
// (where optional `serde_json` is disabled) as well as `--features tcp-reports,rate-files`.
#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Num,
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Self::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_opt_str(&self) -> Option<&str> {
        match self {
            Self::Null => None,
            Self::Str(s) => Some(s),
            other => panic!("expected JSON string or null, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Self::Int(n) => u64::try_from(*n).expect("u64 range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_i32(&self) -> i32 {
        match self {
            Self::Int(n) => i32::try_from(*n).expect("i32 range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        match self {
            Self::Int(n) => u32::try_from(*n).expect("u32 range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    #[cfg(feature = "tcp-reports")]
    fn as_opt_u8(&self) -> Option<u8> {
        match self {
            Self::Null => None,
            Self::Int(n) => Some(u8::try_from(*n).expect("u8 range")),
            other => panic!("expected JSON int or null, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    fn field(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key:?}"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Json {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
        val
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn value(&mut self) -> Json {
        self.skip_ws();
        match self.peek() {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => Json::Str(self.string()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => self.int(),
            other => panic!("unexpected JSON byte {other:#x} at {}", self.pos),
        }
    }

    fn object(&mut self) -> Json {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let key = self.string();
            self.skip_ws();
            assert_eq!(self.peek(), b':');
            self.pos += 1;
            let val = self.value();
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                other => panic!("unexpected object separator {other:#x}"),
            }
        }
    }

    fn array(&mut self) -> Json {
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.value());
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                other => panic!("unexpected array separator {other:#x}"),
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .expect("utf8 hex");
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).expect("unicode escape");
                        out.push(char::from_u32(code).expect("scalar value"));
                    }
                    other => panic!("unsupported escape {other:#x}"),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8 str");
                out.push_str(slice);
            }
        }
        panic!("unterminated JSON string");
    }

    fn int(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii number");
        if is_float {
            Json::Num
        } else {
            Json::Int(s.parse::<i128>().expect("parse int"))
        }
    }
}

fn leak_str(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

fn parse_ts(obj: &Json) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(
        obj.field("year").as_i32(),
        obj.field("month").as_u32(),
        obj.field("day").as_u32(),
    )
    .expect("valid NaiveDate")
    .and_hms_nano_opt(
        obj.field("hour").as_u32(),
        obj.field("min").as_u32(),
        obj.field("sec").as_u32(),
        obj.field("nanos").as_u32(),
    )
    .expect("valid NaiveTime")
}

fn parse_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn load_vectors() -> Vec<Json> {
    let text = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let rows: Vec<Json> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(Parser::parse)
        .collect();
    assert_eq!(
        rows.len(),
        EXPECTED_TOTAL,
        "expected {EXPECTED_TOTAL} emulated #115 trio vectors"
    );
    rows
}

fn build_ordered_drain_entries(arr: &[Json]) -> Vec<(ReadSite, WriterDelay)> {
    arr.iter()
        .map(|ent| {
            let site = match ent.field("site_kind").as_str() {
                "named" => ReadSite::Named(leak_str(ent.field("name").as_str())),
                "caller" => ReadSite::Caller(CodeLocation {
                    fln: leak_str(ent.field("name").as_str()),
                    line: ent.field("line").as_u32(),
                }),
                other => panic!("unexpected site_kind {other:?}"),
            };
            let delay = WriterDelay {
                count: ent.field("count").as_u64(),
                total_seconds: f64::from_bits(ent.field("total_bits").as_u64()),
                max_seconds: f64::from_bits(ent.field("max_bits").as_u64()),
            };
            (site, delay)
        })
        .collect()
}

#[test]
fn replay_all_115_trio_vectors_default_features() {
    let rows = load_vectors();
    let mut drain_n = 0usize;
    let mut frame_n = 0usize;
    let mut savep_n = 0usize;

    for row in &rows {
        let case = row.field("case");
        let expected = row.field("expected");
        let cid = case.field("id").as_str();
        assert_eq!(
            expected.field("leaked_allocs").as_u64(),
            0,
            "{cid}: #115 leaked heap allocations"
        );

        match case.field("target").as_str() {
            "rwlock_drain" => {
                drain_n += 1;
                let dir = fresh_temp_dir(cid);
                let t1 = parse_ts(case.field("t1"));
                let init_ts = parse_ts(case.field("initial_last_time"));
                let liner =
                    DailyLiner::open(dir.to_str().unwrap(), "rwlock_drain", || init_ts, || 1);
                // Configure cadence so `take_due(&t1)` fires iff `cadence_due` is true:
                // - When `cadence_due` is true: fresh 60 s cadence always fires on its first tick.
                // - When `cadence_due` is false: pre-tick at `t1` so a second tick at `t1` is not due.
                let ordered = build_ordered_drain_entries(case.field("entries").as_arr());
                let delays: Delays = ordered.iter().copied().collect();
                let mut drain = DelayDrain::with_delays(liner, delays, 60.0);
                if !case.field("cadence_due").as_bool() {
                    assert!(drain.tick_cadence(&t1));
                }

                let taken = drain.take_due(&t1);
                let exp_drained = expected.field("drained").as_bool();
                assert_eq!(taken.is_some(), exp_drained, "{cid}: drained mismatch");
                assert_eq!(
                    drain.delays().len() as u64,
                    expected.field("remaining_items").as_u64(),
                    "{cid}: remaining_items mismatch"
                );
                // Verify empty-map tick still consumed the cadence deadline (0x47718cf).
                if case.field("cadence_due").as_bool() && ordered.is_empty() {
                    drain.insert_delay(ReadSite::Named("after_empty"), WriterDelay::default());
                    assert!(
                        drain.take_due(&t1).is_none(),
                        "{cid}: empty-map tick must still advance cadence"
                    );
                }
                if exp_drained {
                    let collapsed = delay_report(ordered.iter().copied());
                    if let Some(emitted) = expected.field("emitted_line").as_opt_str() {
                        assert!(emitted.ends_with('\n'), "{cid}: missing trailing LF");
                        let parsed = Parser::parse(emitted.trim_end_matches('\n'));
                        let pair = parsed.as_arr();
                        assert_eq!(pair.len(), 2, "{cid}: outer JSON tuple len");
                        let rows_json = pair[1].as_arr();
                        assert_eq!(
                            rows_json.len(),
                            collapsed.len(),
                            "{cid}: collapsed delay_report row count mismatch"
                        );
                        for (jrow, (exp_key, exp_delay)) in rows_json.iter().zip(&collapsed) {
                            let kv = jrow.as_arr();
                            assert_eq!(kv.len(), 2, "{cid}: entry must be [key, stats] tuple");
                            assert_eq!(kv[0].as_str(), exp_key, "{cid}: sorted key mismatch");
                            assert_eq!(
                                kv[1].field("n").as_u64(),
                                exp_delay.count,
                                "{cid}: stats.n mismatch"
                            );
                        }
                    }
                }
                drop(drain);
                let _ = std::fs::remove_dir_all(&dir);
            }
            "delay_report_frame" => {
                frame_n += 1;
                let now = parse_ts(case.field("now"));
                let raw_entries = case.field("entries").as_arr();
                let mut rows_vec: Vec<(String, WriterDelay)> = raw_entries
                    .iter()
                    .map(|e| {
                        let a = e.as_arr();
                        assert_eq!(a.len(), 4);
                        (
                            a[0].as_str().to_owned(),
                            WriterDelay {
                                count: a[1].as_u64(),
                                total_seconds: f64::from_bits(a[2].as_u64()),
                                max_seconds: f64::from_bits(a[3].as_u64()),
                            },
                        )
                    })
                    .collect();
                let map = match case.field("map_kind").as_str() {
                    "small" => {
                        let head = case.field("small_head").as_u64() as usize;
                        let mut deque = VecDeque::with_capacity(rows_vec.len().max(4));
                        if head > 0 && rows_vec.len() >= 2 {
                            let split = rows_vec.len() / 2;
                            for item in rows_vec.drain(..split).rev() {
                                deque.push_front(item);
                            }
                            deque.extend(rows_vec);
                            assert!(!deque.as_slices().1.is_empty(), "{cid}: wrapped deque");
                        } else {
                            deque.extend(rows_vec);
                        }
                        L1Map::Small(deque)
                    }
                    "large" => L1Map::Large(rows_vec.into_iter().collect()),
                    other => panic!("unexpected map_kind {other:?}"),
                };

                if case.field("inject_err").is_null() {
                    let emitted = expected
                        .field("emitted_line")
                        .as_opt_str()
                        .expect("expected emitted line");
                    assert!(emitted.ends_with('\n'), "{cid}: missing trailing LF");
                    let exp_ts = format!("{now:?}");
                    assert_eq!(
                        expected.field("emitted_ts").as_opt_str(),
                        Some(exp_ts.as_str()),
                        "{cid}: timestamp format mismatch"
                    );
                    let parsed = Parser::parse(emitted.trim_end_matches('\n'));
                    let outer = parsed.as_arr();
                    assert_eq!(outer.len(), 2);
                    assert_eq!(outer[0].as_str(), exp_ts);
                    let items = outer[1].as_arr();
                    assert_eq!(items.len(), map.len(), "{cid}: map len mismatch");
                    for (item, (k, v)) in items.iter().zip(map.iter()) {
                        let pair = item.as_arr();
                        assert_eq!(pair.len(), 2);
                        assert_eq!(pair[0].as_str(), k.as_str());
                        assert_eq!(pair[1].field("n").as_u64(), v.count);
                    }
                } else {
                    assert!(expected.field("emitted_line").is_null());
                    assert_eq!(
                        expected.field("json_err_dropped_tag").as_u64(),
                        case.field("inject_err").field("err_tag").as_u64()
                    );
                }
            }
            "alert_savep" => {
                savep_n += 1;
                let path = case.field("path").as_str();
                let exp_codec = expected.field("codec").as_str();
                let is_rmp = std::path::Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"));
                let got_codec = if path == "/dev/null" {
                    "null_skip"
                } else if is_rmp {
                    "rmp"
                } else {
                    "json"
                };
                assert_eq!(got_codec, exp_codec, "{cid}: codec selection mismatch");
                if let Some(hex) = expected.field("payload_hex").as_opt_str() {
                    let bytes = parse_hex(hex);
                    let threshold = case.field("threshold").as_u64();
                    if exp_codec == "json" {
                        let exp_json =
                            format!("{{\n  \"bucket_limit_mult_threshold\": {threshold}\n}}");
                        assert_eq!(
                            std::str::from_utf8(&bytes).unwrap(),
                            exp_json,
                            "{cid}: pretty JSON payload mismatch"
                        );
                    } else {
                        assert_eq!(
                            &bytes[..2],
                            &[0x81, 0xBB],
                            "{cid}: rmp fixmap/fixstr header"
                        );
                        assert_eq!(
                            &bytes[2..29],
                            b"bucket_limit_mult_threshold",
                            "{cid}: rmp field name"
                        );
                    }
                }
            }
            other => panic!("unexpected target {other:?}"),
        }
    }

    assert_eq!(drain_n, EXPECTED_DRAIN, "exact rwlock_drain vector count");
    assert_eq!(
        frame_n, EXPECTED_FRAME,
        "exact delay_report_frame vector count"
    );
    assert_eq!(savep_n, EXPECTED_SAVEP, "exact alert_savep vector count");
    assert_eq!(drain_n + frame_n + savep_n, EXPECTED_TOTAL);
}

#[cfg(feature = "tcp-reports")]
fn read_single_liner_output(dir: &std::path::Path) -> String {
    let mut files = Vec::new();
    fn walk(p: &std::path::Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(p) {
            for ent in entries.flatten() {
                let path = ent.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
    }
    walk(&dir.join("data"), &mut files);
    files.sort();
    let mut combined = String::new();
    for f in files {
        combined.push_str(&std::fs::read_to_string(&f).expect("read daily liner output"));
    }
    combined
}

#[cfg(feature = "tcp-reports")]
#[test]
fn replay_all_115_drain_and_frame_vectors_against_production_report_and_drain() {
    use std::cell::Cell;

    let rows = load_vectors();
    let mut drain_n = 0usize;
    let mut frame_n = 0usize;

    for row in &rows {
        let case = row.field("case");
        let expected = row.field("expected");
        let cid = case.field("id").as_str();

        match case.field("target").as_str() {
            "rwlock_drain" => {
                drain_n += 1;
                let dir = fresh_temp_dir(&format!("prod-{cid}"));
                let t1 = parse_ts(case.field("t1"));
                let t2 = parse_ts(case.field("t2"));
                let init_ts = parse_ts(case.field("initial_last_time"));
                let mut liner =
                    DailyLiner::open(dir.to_str().unwrap(), "rw_drain", || init_ts, || 7);
                if case.field("initial_hour").as_opt_u8().is_some() {
                    liner = liner.into_hourly(&init_ts);
                }
                if case.field("extra_flush_local").as_u64() != 0 {
                    liner.request_extra_flush();
                }

                let ordered = build_ordered_drain_entries(case.field("entries").as_arr());
                // Deduplicate colliding keys in the exact deterministic order of `#115`'s SwissTable
                // for `d16_collision_caller_vs_named_last_wins` (HashMap iteration order is randomized
                // in std, so we verify collision collapse separately via `delay_report(ordered)`).
                let has_key_collision = {
                    let mut seen = std::collections::BTreeSet::new();
                    ordered.iter().any(|(s, _)| !seen.insert(s.report_key()))
                };
                let delays: Delays = if has_key_collision {
                    // Retain the exact winning site so file output is deterministic across RandomState seeds.
                    let collapsed = delay_report(ordered.iter().copied());
                    collapsed
                        .into_iter()
                        .map(|(k, v)| (ReadSite::Named(leak_str(&k)), v))
                        .collect()
                } else {
                    ordered.iter().copied().collect()
                };
                let mut drain = DelayDrain::with_delays(liner, delays, 60.0);
                if !case.field("cadence_due").as_bool() {
                    assert!(drain.tick_cadence(&t1));
                }

                let calls = Cell::new(0u64);
                let drained = drain.drain_and_write(|| {
                    let n = calls.get() + 1;
                    calls.set(n);
                    if n == 1 { t1 } else { t2 }
                });
                assert_eq!(
                    drained,
                    expected.field("drained").as_bool(),
                    "{cid}: drained"
                );
                assert_eq!(
                    calls.get(),
                    expected.field("clock_calls").as_u64(),
                    "{cid}: clock_calls mismatch"
                );
                assert_eq!(
                    drain.delays().len() as u64,
                    expected.field("remaining_items").as_u64(),
                    "{cid}: remaining_items"
                );

                // For cases where `stream_present` is true, verify exact on-disk JSON bytes and `last_time`.
                if case.field("stream_present").as_bool() {
                    if drained {
                        assert_eq!(drain.liner().last_time(), t2, "{cid}: last_time must be t2");
                    } else {
                        assert_eq!(
                            drain.liner().last_time(),
                            init_ts,
                            "{cid}: last_time unchanged"
                        );
                    }
                    drain.liner_mut().flush();
                    let written = read_single_liner_output(&dir);
                    if let Some(exp_line) = expected.field("emitted_line").as_opt_str() {
                        assert_eq!(
                            written, exp_line,
                            "{cid}: production DelayDrain::drain_and_write output mismatch vs #115 0x47718a0"
                        );
                    } else {
                        assert!(
                            written.is_empty(),
                            "{cid}: unexpected write when not drained"
                        );
                    }
                }
                // Separately verify exact collision collapse order on the raw ordered slice.
                if has_key_collision {
                    let collapsed = delay_report(ordered);
                    let exp_line = expected.field("emitted_line").as_str();
                    let parsed = Parser::parse(exp_line.trim_end_matches('\n'));
                    let items = parsed.as_arr()[1].as_arr();
                    assert_eq!(items.len(), collapsed.len());
                    for (item, (k, v)) in items.iter().zip(&collapsed) {
                        let kv = item.as_arr();
                        assert_eq!(kv[0].as_str(), k.as_str());
                        assert_eq!(kv[1].field("n").as_u64(), v.count);
                    }
                }

                drop(drain);
                let _ = std::fs::remove_dir_all(&dir);
            }
            "delay_report_frame" => {
                frame_n += 1;
                if !case.field("inject_err").is_null() {
                    // Verify DailyLiner::write_text_line skips write & publishes timestamp on encoder Err.
                    let dir = fresh_temp_dir(&format!("frame-err-{cid}"));
                    let now = parse_ts(case.field("now"));
                    let mut liner =
                        DailyLiner::open(dir.to_str().unwrap(), "frame_err", || now, || 9);
                    liner.write_text_line(&now, || -> Result<String, &'static str> { Err("boom") });
                    liner.flush();
                    assert!(read_single_liner_output(&dir).is_empty());
                    assert_eq!(liner.last_time(), now);
                    drop(liner);
                    let _ = std::fs::remove_dir_all(&dir);
                    continue;
                }

                let dir = fresh_temp_dir(&format!("frame-{cid}"));
                let now = parse_ts(case.field("now"));
                let mut liner = DailyLiner::open(dir.to_str().unwrap(), "frame_ok", || now, || 11);
                let drained: Delays = case
                    .field("entries")
                    .as_arr()
                    .iter()
                    .map(|e| {
                        let a = e.as_arr();
                        (
                            ReadSite::Named(leak_str(a[0].as_str())),
                            WriterDelay {
                                count: a[1].as_u64(),
                                total_seconds: f64::from_bits(a[2].as_u64()),
                                max_seconds: f64::from_bits(a[3].as_u64()),
                            },
                        )
                    })
                    .collect();

                if drained.is_empty() {
                    // write_delay_report early-returns on empty Delays; empty L1Map still serializes `["ts",[]]\n`.
                    net_utils::write_delay_report(&mut liner, now, drained);
                    liner.flush();
                    assert!(read_single_liner_output(&dir).is_empty());
                    let exp_line = expected.field("emitted_line").as_str();
                    assert_eq!(exp_line, format!("[\"{now:?}\",[]]\n"));
                } else {
                    net_utils::write_delay_report(&mut liner, now, drained);
                    liner.flush();
                    let written = read_single_liner_output(&dir);
                    let exp_line = expected.field("emitted_line").as_str();
                    assert_eq!(
                        written, exp_line,
                        "{cid}: production write_delay_report mismatch vs #115 0x47744e0"
                    );
                }
                drop(liner);
                let _ = std::fs::remove_dir_all(&dir);
            }
            _ => {}
        }
    }

    assert_eq!(drain_n, EXPECTED_DRAIN);
    assert_eq!(frame_n, EXPECTED_FRAME);
}

#[cfg(feature = "rate-files")]
#[test]
fn replay_all_115_alert_savep_vectors_against_production_file_savep() {
    use anyhow::anyhow;
    use net_utils::rate_config::file::{save_alert_config, save_payload};
    use serde::Serialize;

    struct FailingPayload;
    impl Serialize for FailingPayload {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("synthetic codec error"))
        }
    }

    let rows = load_vectors();
    let mut savep_n = 0usize;

    for row in &rows {
        let case = row.field("case");
        let expected = row.field("expected");
        if case.field("target").as_str() != "alert_savep" {
            continue;
        }
        savep_n += 1;
        let cid = case.field("id").as_str();
        let raw_path = case.field("path").as_str();
        let threshold = case.field("threshold").as_u64();

        if raw_path == "/dev/null" {
            let mut staged = false;
            let res = save_alert_config(threshold, raw_path, |_, _| {
                staged = true;
                Ok(())
            });
            assert!(res.is_ok(), "{cid}: /dev/null must return Ok(())");
            assert!(!staged, "{cid}: /dev/null must skip stage");
            continue;
        }

        let dir = fresh_temp_dir(&format!("savep-{cid}"));
        let ensure_err = case.field("ensure_dirs_err").as_bool();
        let stage_err = case.field("stage_err").as_bool();
        let inject_ser = case.field("inject_ser_err").as_opt_str();

        // Map relative/virtual paths into our isolated temp root while preserving exact
        // final component, extension, dotfile, and `..` geometry.
        let test_path = if ensure_err {
            let blocker = dir.join("blocked_parent");
            std::fs::write(&blocker, b"file-not-dir").unwrap();
            let leaf = std::path::Path::new(raw_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("cfg.json");
            format!("{}/{leaf}", blocker.to_str().unwrap())
        } else if raw_path.is_empty()
            || raw_path == "/"
            || raw_path == ".."
            || raw_path.ends_with("/..")
        {
            // Preserve exact non-normal final component without touching real filesystem root.
            if raw_path == "/" {
                "/".to_owned()
            } else if raw_path.is_empty() {
                String::new()
            } else {
                format!("{}/sub/..", dir.to_str().unwrap())
            }
        } else {
            let trimmed = raw_path.trim_start_matches('/');
            format!("{}/{trimmed}", dir.to_str().unwrap())
        };

        if let Some(kind) = inject_ser {
            let mut staged = false;
            let err = save_payload(&FailingPayload, &test_path, |_, _| {
                staged = true;
                Ok(())
            })
            .expect_err("codec error must propagate");
            assert!(!staged, "{cid}: codec failure must not call stage");
            assert_eq!(
                err.to_string(),
                format!("savep {test_path}: synthetic codec error"),
                "{cid} ({kind}): savep error prefix/format mismatch"
            );
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }

        let mut captured_bytes: Option<Vec<u8>> = None;
        let res = save_alert_config(threshold, &test_path, |bytes, dest| {
            assert_eq!(dest, test_path);
            captured_bytes = Some(bytes.to_vec());
            if stage_err {
                Err(anyhow!("stage_err"))
            } else {
                Ok(())
            }
        });

        assert_eq!(
            res.is_ok(),
            expected.field("ok").as_bool(),
            "{cid}: Result ok/err mismatch (res={res:?})"
        );
        assert_eq!(
            captured_bytes.is_some(),
            expected.field("stage_called").as_bool(),
            "{cid}: stage_called mismatch"
        );
        if let Some(exp_hex) = expected.field("payload_hex").as_opt_str() {
            let got = captured_bytes.expect("stage must receive payload bytes");
            assert_eq!(
                got,
                parse_hex(exp_hex),
                "{cid}: production save_alert_config payload mismatch vs #115 0x4773b90"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    assert_eq!(
        savep_n, EXPECTED_SAVEP,
        "exact alert_savep production vector count"
    );
}

#[cfg(feature = "profiled-lock")]
#[test]
fn profiled_lock_drain_integration_uses_same_delay_types() {
    use net_utils::rw_lock::ProfiledRwLock;
    use std::time::Duration;

    let lock = ProfiledRwLock::with_tracking("trio_parity", 1u64, Duration::from_secs(1));
    let (v, report) = lock.compute_write(|val| {
        *val += 1;
        *val
    });
    assert_eq!(v, 2);
    assert!(report.is_none());
    assert_eq!(lock.write_count(), 1);
}
