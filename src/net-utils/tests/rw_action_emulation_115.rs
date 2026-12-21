//! Differential replay of live #115 x86_115.py emulated vectors for the
//! `ProfiledRwLock` action observer closure (`0x4772530..0x47729e3`, 1,203 B)
//! against `src/net-utils/src/rw_lock.rs`.
//!
//! Reads `research/work-items/RE-012-i3911-rw-action-emulation-115/vectors.jsonl`
//! (generated directly from pinned `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) and verifies
//! every emulated vector bit-for-bit against `Rules::compute` (both `Small`
//! unwrapped/wrapped `VecDeque` and `Large` `BTreeMap` threshold maps, plus
//! `Rules::slow_abci`, `Access::Display`, and `#[cfg(feature = "profiled-lock")]`
//! `ProfiledRwLock` integration).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use net_utils::rw_lock::{
    Access, CRITICAL_WRITE_THRESHOLD_MS, Observer, Rules, SLOW_WRITE_THRESHOLD_MS,
};
use node115_base::l1_map::L1Map;

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-012-i3911-rw-action-emulation-115/vectors.jsonl")
}

// Minimal std-only JSON parser so this test runs cleanly under default features
// (where optional `serde_json` is disabled) as well as `--all-features`.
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
        self.pos += 1; // '{'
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
        self.pos += 1; // '['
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
                // Copy raw UTF-8 sequence starting at (self.pos - 1).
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
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii int");
        Json::Int(s.parse::<i128>().expect("parse int"))
    }
}

fn parse_hex_u64(s: &str) -> u64 {
    let body = s
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("expected 0x-prefixed hex u64, got {s:?}"));
    u64::from_str_radix(body, 16).expect("hex u64")
}

fn leak_str(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

fn build_limits(spec: &Json) -> Option<L1Map<&'static str, f64>> {
    let kind = spec.field("kind").as_str();
    if kind == "none" {
        return None;
    }
    let mut rows: Vec<(&'static str, f64)> = spec
        .field("entries")
        .as_arr()
        .iter()
        .map(|pair| {
            let pair = pair.as_arr();
            assert_eq!(pair.len(), 2);
            let key = leak_str(pair[0].as_str());
            let val = f64::from_bits(pair[1].as_u64());
            (key, val)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));

    match kind {
        "small" => {
            let head = spec
                .as_obj()
                .get("head")
                .map_or(0usize, |v| usize::try_from(v.as_u64()).unwrap());
            let mut deque = VecDeque::with_capacity(rows.len().max(4));
            if head > 0 && rows.len() >= 2 {
                // Force a wrapped two-slice VecDeque layout so binary_search_by exercises
                // both ring halves, mirroring #115 0x476b250.
                let split = rows.len() / 2;
                for &(k, v) in rows[..split].iter().rev() {
                    deque.push_front((k, v));
                }
                deque.extend(rows[split..].iter().copied());
                assert!(
                    !deque.as_slices().1.is_empty(),
                    "expected wrapped two-slice VecDeque"
                );
            } else {
                deque.extend(rows);
            }
            Some(L1Map::Small(deque))
        }
        "large" => Some(L1Map::Large(rows.into_iter().collect())),
        other => panic!("unexpected L1Map kind: {other:?}"),
    }
}

#[test]
fn replay_all_115_rw_action_emulation_vectors() {
    let text = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 75, "expected 75 emulated #115 action vectors");

    let mut read_n = 0usize;
    let mut write_n = 0usize;
    let mut call_once_n = 0usize;

    for line in lines {
        let row = Parser::parse(line);
        let case = row.field("case");
        let expected = row.field("expected");
        let cid = case.field("id").as_str();

        let lock_name = case.field("lock_name").as_str();
        let access_byte = case.field("access").as_u64();
        let access = match access_byte {
            0 => {
                read_n += 1;
                Access::Read
            }
            1 => {
                write_n += 1;
                Access::Write
            }
            other => panic!("unexpected access discriminant {other} on {cid}"),
        };
        if case.field("via_call_once").as_bool() {
            call_once_n += 1;
        }
        let action = case.field("action").as_str();
        let primary = build_limits(case.field("primary"));
        let secondary = build_limits(case.field("secondary"));

        let rules = Rules::new(lock_name.to_owned(), access, primary, secondary);
        let observed: Observer = rules.compute(action);

        let exp_name = expected.field("name").as_str();
        let exp_primary_bits = parse_hex_u64(expected.field("primary_bits").as_str());
        let exp_secondary_some = expected.field("secondary_some").as_bool();
        let exp_secondary_bits = parse_hex_u64(expected.field("secondary_bits").as_str());

        assert!(
            !expected.field("mode").as_bool(),
            "{cid}: #115 0x4772530 must pass mode=false"
        );
        assert!(
            expected.field("scaled").as_bool(),
            "{cid}: #115 0x4772530 must set scaled=true"
        );
        assert!(exp_secondary_some, "{cid}: #115 0x4772530 must set Some(secondary)");

        assert_eq!(observed.name, exp_name, "{cid}: observer name mismatch");
        assert_eq!(
            observed.primary.to_bits(),
            exp_primary_bits,
            "{cid}: primary f64 bits mismatch"
        );
        let got_sec = observed
            .secondary
            .unwrap_or_else(|| panic!("{cid}: Rules::compute returned secondary=None"));
        assert_eq!(
            got_sec.to_bits(),
            exp_secondary_bits,
            "{cid}: secondary f64 bits mismatch"
        );

        // Verify capture immutability across repeated calls (0x4772530 borrows self).
        let repeat = rules.compute(action);
        assert_eq!(repeat.name, exp_name, "{cid}: repeat call name mismatch");
        assert_eq!(
            repeat.primary.to_bits(),
            exp_primary_bits,
            "{cid}: repeat call primary mismatch"
        );
        assert_eq!(
            repeat.secondary.unwrap().to_bits(),
            exp_secondary_bits,
            "{cid}: repeat call secondary mismatch"
        );
    }

    assert!(read_n > 0 && write_n > 0 && call_once_n == 5);
}

#[test]
fn slow_abci_rules_and_layout_match_115_action_observer() {
    assert_eq!(std::mem::size_of::<Rules>(), 0x60);
    assert_eq!(SLOW_WRITE_THRESHOLD_MS, 50);
    assert_eq!(CRITICAL_WRITE_THRESHOLD_MS, 350);
    assert_eq!(Access::Read.to_string(), "read");
    assert_eq!(Access::Write.to_string(), "write");

    let write_rules = Rules::slow_abci("node_slow_abci_engine".to_owned(), Access::Write);
    let hit = write_rules.compute("spawn_slow_abci_driver_apply_block");
    assert_eq!(
        hit.name,
        "profiled_rw_lock/node_slow_abci_engine/compute_write/spawn_slow_abci_driver_apply_block"
    );
    assert_eq!(hit.primary.to_bits(), 0.05_f64.to_bits());
    assert_eq!(hit.secondary.unwrap().to_bits(), 0.35_f64.to_bits());

    let read_rules = Rules::slow_abci("node_slow_abci_engine".to_owned(), Access::Read);
    let miss = read_rules.compute("spawn_slow_abci_driver_apply_block");
    assert_eq!(
        miss.name,
        "profiled_rw_lock/node_slow_abci_engine/compute_read/spawn_slow_abci_driver_apply_block"
    );
    assert_eq!(miss.primary.to_bits(), 0.02_f64.to_bits());
    assert_eq!(miss.secondary.unwrap().to_bits(), 0.5_f64.to_bits());
}

#[cfg(feature = "profiled-lock")]
#[test]
fn profiled_rw_lock_accepts_emulated_threshold_maps_and_disables_write_sampling() {
    use net_utils::rw_lock::{ProfiledRwLock, ReadSite};

    let mut primary = L1Map::new();
    primary.insert("compute_write/spawn_slow_abci_driver_apply_block", 0.05);
    let secondary = L1Map::Large(BTreeMap::from([(
        "compute_write/spawn_slow_abci_driver_apply_block",
        0.35,
    )]));

    let lock = ProfiledRwLock::with_thresholds(
        "node_slow_abci_engine",
        10u64,
        Some(primary),
        Some(secondary),
        true,
    )
    .without_write_sampling();

    assert_eq!(lock.metric_name(), "profiled_rw_lock/node_slow_abci_engine");
    let (v, report) = lock.compute_write(|val| {
        *val += 5;
        *val
    });
    assert_eq!(v, 15);
    assert!(report.is_none());
    assert_eq!(lock.compute_read(ReadSite::Named("check"), |val| *val), 15);
    assert_eq!(lock.write_count(), 1);
    assert_eq!(lock.read_count(), 1);
}
