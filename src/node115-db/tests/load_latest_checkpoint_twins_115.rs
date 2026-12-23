//! Differential replay of offline `#115` `x86_115.py` emulated vectors for the
//! exact-height checkpoint discovery (`load-latest-checkpoint`) twins:
//! - Twin A: `0x25d3f20..0x25d4cab` (`3,467 B`, `762` decoded insns, `9` distinct direct callees)
//! - Twin B: `0x59ffa30..0x5a007bb` (`3,467 B`, `762` decoded insns, `9` distinct direct callees)
//!
//! Reads `research/work-items/RE-009-i3910-load-latest-checkpoint-twins-115/vectors.jsonl`
//! (generated directly from pinned `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and cross-checks
//! every vector against real `node115_db::db_home` and `node115_db::checkpoint_discovery` APIs.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use node115_db::checkpoint_discovery::{
    ScanError, find_checkpoint, scan_message_with_mode, scan_with_mode,
};
use node115_db::db_home::{CheckpointCandidate, CheckpointHome, DbHome};

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../research/work-items/RE-009-i3910-load-latest-checkpoint-twins-115/vectors.jsonl",
    )
}

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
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
            Self::Str(s) => Some(s.as_str()),
            other => panic!("expected JSON null or string, got {other:?}"),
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
                        if (0xD800..=0xDBFF).contains(&code) {
                            assert_eq!(&self.bytes[self.pos..self.pos + 2], b"\\u");
                            self.pos += 2;
                            let low_hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .expect("utf8 low hex");
                            self.pos += 4;
                            let low = u32::from_str_radix(low_hex, 16).expect("low surrogate");
                            assert!((0xDC00..=0xDFFF).contains(&low));
                            let scalar = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            out.push(char::from_u32(scalar).expect("surrogate scalar"));
                        } else {
                            out.push(char::from_u32(code).expect("scalar value"));
                        }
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
                out.push_str(std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8"));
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
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii int");
        Json::Int(s.parse::<i128>().expect("parse int"))
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hl115-load-ckpt-twins-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct ReplayStats {
    stages: BTreeMap<String, usize>,
    realizable: usize,
    emulation_only: usize,
    sticky_once_checked: usize,
}

fn check_vector(case: &Json, expected: &Json, stats: &mut ReplayStats) {
    let cid = case.field("id").as_str();
    let home_str = case.field("home").as_str();
    let height = case.field("height").as_u64();
    let outer_is_dir = case.field("outer_is_dir").as_bool();
    let read_dir_err = case.field("read_dir_err").as_opt_str();
    let override_paths = case.field("numeric_paths_override");
    let expected_outer = expected.field("outer").as_str();
    let expected_stage = expected.field("scan_stage").as_str();
    let expected_err = expected.field("error_msg").as_opt_str();
    let expected_found = expected.field("found");

    *stats.stages.entry(expected_stage.to_owned()).or_insert(0) += 1;

    // 1. Always cross-check `CheckpointHome::base()` verbatim against `#115` `format!("{home}/checkpoint")`,
    //    and `DbHome::checkpoint_subdir()` for every non-empty home.
    //    Boundary note: `DbHome::new(Path::new("")).checkpoint_subdir()` intentionally stays relative
    //    ("checkpoint", tested by `tests/checkpoint_home.rs`), whereas `CheckpointHome("").base()` emits
    //    native `"/checkpoint"`.
    assert_eq!(
        CheckpointHome(home_str.to_owned()).base(),
        expected_outer,
        "{cid}: CheckpointHome::base() diverged from #115"
    );
    if !home_str.is_empty() {
        let model_home = DbHome::new(Path::new(home_str)).unwrap();
        assert_eq!(
            model_home.checkpoint_subdir().to_str().unwrap(),
            expected_outer,
            "{cid}: DbHome::checkpoint_subdir() diverged from #115"
        );
    }

    // 2. Always cross-check exact `LimitedDisplay` error formatting on the three formatted scan stages
    //    (`missing`, `no_heights`, `no_complete`), including >10,000-byte `[...]` truncation!
    match expected_stage {
        "missing" => {
            let rendered = ScanError::Missing(PathBuf::from(expected_outer)).to_string();
            assert_eq!(
                Some(rendered.as_str()),
                expected_err,
                "{cid}: ScanError::Missing Display diverged from #115"
            );
        }
        "no_heights" => {
            let names: BTreeSet<String> = case
                .field("dir_entries")
                .as_arr()
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect();
            let rendered = ScanError::NoHeights(names).to_string();
            assert_eq!(
                Some(rendered.as_str()),
                expected_err,
                "{cid}: ScanError::NoHeights Display diverged from #115"
            );
        }
        "no_complete" if override_paths.is_null() => {
            // For normal canonical paths (every numeric entry rejected), `ScanError::NoComplete` formats
            // both vectors identically with `LimitedDisplay`.
            let prefix = format!("{expected_outer}/");
            let mut heights: Vec<u64> = case
                .field("dir_entries")
                .as_arr()
                .iter()
                .filter_map(|v| v.as_str().strip_prefix(&prefix)?.parse::<u64>().ok())
                .collect();
            heights.sort_unstable_by(|a, b| b.cmp(a));
            let canonical: Vec<String> = heights
                .into_iter()
                .map(|h| format!("{prefix}{h}"))
                .collect();
            let rendered = ScanError::NoComplete(canonical).to_string();
            assert_eq!(
                Some(rendered.as_str()),
                expected_err,
                "{cid}: ScanError::NoComplete Display diverged from #115"
            );
        }
        _ => {}
    }

    // 3. Replay filesystem-realizable vectors end-to-end through `DbHome::find_checkpoint_at`,
    //    `DbHome::scan_checkpoints`, and `scan_message_with_mode` on an isolated temporary tree.
    //    Emulation-only boundary: vectors with synthetic `numeric_paths_override`, `read_dir_err`
    //    (cannot reliably trigger EACCES portably as root), empty `home`, or >255-byte path components
    //    are verified at the formatting/model layer above rather than materialized on host filesystems.
    let home_too_long = home_str.len() > 128;
    let entries = case.field("dir_entries").as_arr();
    let any_entry_unmaterializable = entries.iter().any(|e| {
        let s = e.as_str();
        s.is_empty()
            || !s.starts_with(&format!("{expected_outer}/"))
            || s.len() - expected_outer.len() - 1 > 128
    });
    let realizable = override_paths.is_null()
        && read_dir_err.is_none()
        && !home_str.is_empty()
        && !home_too_long
        && !any_entry_unmaterializable;

    if !realizable {
        stats.emulation_only += 1;
        return;
    }
    stats.realizable += 1;

    let tmp = TempDir::new(cid);
    let live_home_path = if home_str.ends_with('/') {
        let mut s = tmp.path().join("home").into_os_string();
        s.push("/");
        PathBuf::from(s)
    } else {
        tmp.path().join("home")
    };
    fs::create_dir_all(&live_home_path).unwrap();
    let db = DbHome::new(&live_home_path).unwrap();
    let live_outer = db.checkpoint_subdir();

    let global_set: HashSet<&str> = case
        .field("global_markers")
        .as_arr()
        .iter()
        .map(Json::as_str)
        .collect();
    let evm_set: HashSet<&str> = case
        .field("evm_markers")
        .as_arr()
        .iter()
        .map(Json::as_str)
        .collect();

    if outer_is_dir {
        fs::create_dir_all(&live_outer).unwrap();
        let virt_prefix = format!("{expected_outer}/");
        for entry in entries {
            let virt = entry.as_str();
            let rel = virt.strip_prefix(&virt_prefix).unwrap();
            let dir = live_outer.join(rel);
            fs::create_dir_all(&dir).unwrap();
            if global_set.contains(virt) {
                fs::write(dir.join("CHECKPOINT_COMPLETE"), b"").unwrap();
            }
            if evm_set.contains(virt) {
                fs::write(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
            }
        }
        // Also materialize markers on canonical directories when alias spellings (e.g. "+0042") exist.
        for virt in global_set.iter().chain(evm_set.iter()) {
            if let Some(rel) = virt.strip_prefix(&virt_prefix) {
                let dir = live_outer.join(rel);
                if dir.is_dir() {
                    if global_set.contains(virt) {
                        fs::write(dir.join("CHECKPOINT_COMPLETE"), b"").unwrap();
                    }
                    if evm_set.contains(virt) {
                        fs::write(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
                    }
                }
            }
        }
    }

    // Cross-check `DbHome::find_checkpoint_at(height)` and standalone `find_checkpoint(&live_outer, height)`.
    let got_db = db.find_checkpoint_at(height);
    let got_standalone = find_checkpoint(&live_outer, height);
    assert_eq!(
        got_db, got_standalone,
        "{cid}: DbHome::find_checkpoint_at diverged from standalone find_checkpoint"
    );

    if expected_found.is_null() {
        assert!(
            got_db.is_none(),
            "{cid}: expected None from find_checkpoint_at({height}), got {got_db:?}"
        );
    } else {
        let cand =
            got_db.unwrap_or_else(|| panic!("{cid}: expected Some for height {height}, got None"));
        assert_eq!(
            cand.height,
            expected_found.field("height").as_u64(),
            "{cid}: matched height mismatch"
        );
        let virt_path = expected_found.field("path").as_str();
        let rel = virt_path
            .strip_prefix(&format!("{expected_outer}/"))
            .unwrap();
        let expected_live_path = PathBuf::from(format!("{}/{rel}", live_outer.to_str().unwrap()));
        assert_eq!(
            cand.path, expected_live_path,
            "{cid}: matched path mismatch"
        );
    }

    // Cross-check exact `Once` probe counts on sticky-Once vectors using `scan_message_with_mode`
    // and `scan_with_mode` (accounting for the 2 outer `exact::select` calls on entry + scan error!).
    if case.field("once_uninit").as_bool() && case.field("once_sticky").as_bool() {
        stats.sticky_once_checked += 1;
        let scan_once = Cell::new(0usize);
        let res_msg = scan_message_with_mode(&live_outer, || scan_once.set(scan_once.get() + 1));
        let outer_once = if res_msg.is_err() { 2usize } else { 1usize };
        let total_once = scan_once.get() + outer_once;
        assert_eq!(
            total_once as u64,
            expected.field("once_inits").as_u64(),
            "{cid}: sticky Once init count mismatch vs #115"
        );

        let scan_once2 = Cell::new(0usize);
        let res_typed = scan_with_mode(&live_outer, || scan_once2.set(scan_once2.get() + 1));
        assert_eq!(
            scan_once2.get(),
            scan_once.get(),
            "{cid}: typed vs message scan Once mismatch"
        );
        assert_eq!(
            res_typed.map_err(|e| e.to_string()),
            res_msg,
            "{cid}: scan_with_mode error message diverged from scan_message_with_mode"
        );
    }

    // Cross-check exact candidate list (order, count, heights, paths, duplicates) or exact
    // rendered error message via `DbHome::scan_checkpoints`.
    let scan_res = db.scan_checkpoints();
    let live_outer_str = live_outer.to_str().unwrap();
    match expected_stage {
        "missing" => {
            let err = scan_res.expect_err("expected ScanError::Missing");
            assert!(matches!(err, ScanError::Missing(_)), "{cid}");
            assert_eq!(
                err.to_string(),
                expected_err
                    .unwrap()
                    .replace(expected_outer, live_outer_str),
                "{cid}: live ScanError::Missing message mismatch"
            );
        }
        "no_heights" => {
            let err = scan_res.expect_err("expected ScanError::NoHeights");
            assert!(matches!(err, ScanError::NoHeights(_)), "{cid}");
            assert_eq!(
                err.to_string(),
                expected_err
                    .unwrap()
                    .replace(expected_outer, live_outer_str),
                "{cid}: live ScanError::NoHeights message mismatch"
            );
        }
        "no_complete" => {
            let err = scan_res.expect_err("expected ScanError::NoComplete");
            assert!(matches!(err, ScanError::NoComplete(_)), "{cid}");
            assert_eq!(
                err.to_string(),
                expected_err
                    .unwrap()
                    .replace(expected_outer, live_outer_str),
                "{cid}: live ScanError::NoComplete message mismatch"
            );
        }
        "ok_hit" | "ok_miss" => {
            let rows = scan_res.expect("expected Ok rows");
            let virt_prefix = format!("{expected_outer}/");
            let mut heights: Vec<u64> = entries
                .iter()
                .filter_map(|e| e.as_str().strip_prefix(&virt_prefix)?.parse::<u64>().ok())
                .collect();
            heights.sort_unstable_by(|a, b| b.cmp(a));
            let expected_rows: Vec<CheckpointCandidate> = heights
                .into_iter()
                .filter_map(|h| {
                    let virt_canon = format!("{virt_prefix}{h}");
                    if global_set.contains(virt_canon.as_str())
                        || evm_set.contains(virt_canon.as_str())
                    {
                        Some(CheckpointCandidate {
                            height: h,
                            path: PathBuf::from(format!("{live_outer_str}/{h}")),
                        })
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(
                rows, expected_rows,
                "{cid}: scan_checkpoints exact candidate sequence diverged from #115"
            );
        }
        other => panic!("unexpected stage {other:?}"),
    }
}

#[test]
fn replay_all_115_load_latest_checkpoint_twin_vectors() {
    let text = fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        28,
        "expected 28 total paired twin vectors in vectors.jsonl"
    );

    let mut stats = ReplayStats::default();
    for line in lines {
        let row = Parser::parse(line);
        let case = row.field("case");
        let expected = row.field("expected");
        assert_eq!(expected.field("leaks").as_u64(), 0);
        check_vector(case, expected, &mut stats);
    }

    assert_eq!(stats.realizable, 18, "exact disk-replayed vector count");
    assert_eq!(
        stats.emulation_only, 10,
        "exact emulation-only vector count"
    );
    assert_eq!(
        stats.realizable + stats.emulation_only,
        28,
        "all vectors accounted for"
    );
    assert_eq!(
        stats.sticky_once_checked, 6,
        "exact realizable sticky-Once check count"
    );
    assert_eq!(stats.stages.get("missing").copied().unwrap_or(0), 4);
    assert_eq!(stats.stages.get("listing_err").copied().unwrap_or(0), 1);
    assert_eq!(stats.stages.get("no_heights").copied().unwrap_or(0), 3);
    assert_eq!(stats.stages.get("no_complete").copied().unwrap_or(0), 4);
    assert_eq!(stats.stages.get("ok_hit").copied().unwrap_or(0), 14);
    assert_eq!(stats.stages.get("ok_miss").copied().unwrap_or(0), 2);
}

#[test]
fn marker_directory_is_rejected_and_not_admitted_as_regular_file() {
    // Directly verifies `predicate::matches_kind::<false>` (`info.is_file()` only, rejecting directories).
    let tmp = TempDir::new("marker_dir_reject");
    let db = DbHome::new(tmp.path()).unwrap();
    let dir = db.checkpoint_subdir().join("42");
    fs::create_dir_all(dir.join("CHECKPOINT_COMPLETE")).unwrap();
    fs::create_dir_all(dir.join("CHECKPOINT_COMPLETE_EVMSTATE")).unwrap();
    assert!(db.find_checkpoint_at(42).is_none());

    // Replacing EVM marker directory with a regular file admits height 42.
    fs::remove_dir(dir.join("CHECKPOINT_COMPLETE_EVMSTATE")).unwrap();
    fs::write(dir.join("CHECKPOINT_COMPLETE_EVMSTATE"), b"").unwrap();
    let found = db.find_checkpoint_at(42).unwrap();
    assert_eq!(found.height, 42);
    assert_eq!(found.path, dir);
}
