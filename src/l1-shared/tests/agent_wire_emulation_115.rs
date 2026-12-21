//! Byte-for-byte cross-check of pure-Rust `l1_shared::agent_wire` against all offline
//! `#115` `tools/x86_115.py` emulated vectors in
//! `research/work-items/RE-010-i3914-agent-wire-emulation-115/vectors.jsonl`.
//!
//! Zero external crates: uses a small strict JSONL parser in pure `std`.

use std::collections::BTreeMap;

use l1_shared::agent_erase::{Agent as EraseAgent, Moment};
use l1_shared::agent_wire::{
    encode_hex_address, serialize_extra_agent_msgpack, serialize_extra_agent_msgpack_into,
    serialize_extra_agent_pretty_json, serialize_extra_agent_pretty_json_into,
    serialize_main_agent_pretty_json, serialize_main_agent_pretty_json_into, AgentTimestamp,
    AgentWireError, ExtraAgent, MainAgent, MsgPackStructMode, PrettyJsonState,
};
use l1_shared::Address;

const VECTORS_JSONL: &str =
    include_str!("../../../research/work-items/RE-010-i3914-agent-wire-emulation-115/vectors.jsonl");

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected object, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::U64(v) => *v,
            other => panic!("expected u64, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            JsonVal::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(v) => v,
            other => panic!("expected array, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch, "at byte {}", self.pos);
        self.pos += 1;
    }

    fn parse_val(&mut self) -> JsonVal {
        self.skip_ws();
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                JsonVal::Null
            }
            b'0'..=b'9' => JsonVal::U64(self.parse_u64()),
            other => panic!("unexpected byte 0x{other:02x} at {}", self.pos),
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.expect(b':');
            let v = self.parse_val();
            map.insert(k, v);
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b'}');
                break;
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_arr(&mut self) -> JsonVal {
        self.expect(b'[');
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return JsonVal::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b']');
                break;
            }
        }
        JsonVal::Arr(out)
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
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
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .expect("utf8 hex");
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).expect("valid \\uXXXX");
                        out.push(char::from_u32(code).expect("scalar value"));
                    }
                    other => panic!("unsupported escape 0x{other:02x}"),
                }
            } else {
                // Only ASCII appears inside JSON strings in vectors.jsonl (payloads are hex).
                assert!(b < 0x80, "non-ASCII raw byte in JSON string");
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_u64(&mut self) -> u64 {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .expect("ascii digits")
            .parse::<u64>()
            .expect("valid u64")
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for pair in b.chunks_exact(2) {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex char 0x{other:02x}"),
    }
}

fn decode_address(s: &str) -> Address {
    let raw = decode_hex(s);
    assert_eq!(raw.len(), 20, "address must be 20 bytes");
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&raw);
    addr
}

fn decode_valid_until(val: &JsonVal) -> Result<Option<AgentTimestamp>, AgentWireError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Obj(m) => {
            let ymdf = m["ymdf"].as_u64() as u32;
            let secs = m["secs"].as_u64() as u32;
            let frac = m["frac"].as_u64() as u32;
            AgentTimestamp::from_raw_packed(ymdf, secs, frac).map(Some)
        }
        other => panic!("unexpected valid_until value {other:?}"),
    }
}

#[test]
fn replay_all_node115_emulated_vectors() {
    let mut count = 0usize;
    let mut main_json_count = 0usize;
    let mut extra_json_count = 0usize;
    let mut extra_rmp_count = 0usize;

    for line in VECTORS_JSONL.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut p = Parser::new(line);
        let root = p.parse_val();
        p.skip_ws();
        assert_eq!(p.pos, line.len(), "trailing bytes on line");

        let obj = root.as_obj();
        let case = obj["case"].as_obj();
        let expected = obj["expected"].as_obj();
        let id = case["id"].as_str();
        let kind = case["kind"].as_str();
        let address = decode_address(case["address"].as_str());
        let prefix = decode_hex(case["prefix_hex"].as_str());
        let status = expected["status"].as_str();

        let ts_res = decode_valid_until(&case["valid_until"]);

        match kind {
            "main_json" => {
                main_json_count += 1;
                let indent = decode_hex(case["indent_hex"].as_str());
                let cur_indent = case["current_indent"].as_u64() as usize;
                let mut state = PrettyJsonState::with_indent(&indent, cur_indent);
                let mut out = prefix.clone();

                if status == "ok" {
                    let valid_until = ts_res.unwrap_or_else(|e| panic!("{id}: unexpected err {e}"));
                    let agent = MainAgent {
                        valid_until,
                        address,
                    };
                    serialize_main_agent_pretty_json_into(&agent, &mut state, &mut out)
                        .unwrap_or_else(|e| panic!("{id}: serialize failed: {e}"));

                    let expected_bytes = decode_hex(expected["output_hex"].as_str());
                    assert_eq!(out, expected_bytes, "{id}: output bytes mismatch");
                    assert_eq!(
                        state.current_indent as u64,
                        expected["final_current_indent"].as_u64(),
                        "{id}: final_current_indent mismatch"
                    );
                    assert_eq!(
                        state.has_value,
                        expected["final_has_value"].as_bool(),
                        "{id}: final_has_value mismatch"
                    );
                    if prefix.is_empty() && indent == b"  " && cur_indent == 0 {
                        assert_eq!(
                            serialize_main_agent_pretty_json(&agent).as_bytes(),
                            expected_bytes.as_slice(),
                            "{id}: convenience wrapper mismatch"
                        );
                    }
                } else {
                    assert_eq!(status, "panic", "{id}: unexpected status {status}");
                    let loc = expected["panic_location"].as_arr();
                    assert_eq!(loc.len(), 3, "{id}: panic_location must be [path, line, col]");
                    assert!(!loc[0].as_str().is_empty() && loc[1].as_u64() > 0 && loc[2].as_u64() > 0);
                    let panic_kind = expected["panic_kind"].as_str();
                    match panic_kind {
                        "add_overflow" => {
                            let agent = MainAgent {
                                valid_until: ts_res.unwrap(),
                                address,
                            };
                            assert_eq!(
                                serialize_main_agent_pretty_json_into(&agent, &mut state, &mut out),
                                Err(AgentWireError::IndentOverflow),
                                "{id}: expected IndentOverflow"
                            );
                        }
                        "bounds_check" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::InvalidPackedDate(_))),
                                "{id}: expected InvalidPackedDate, got {ts_res:?}"
                            );
                        }
                        "expect_err" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::HourOverflow(_))),
                                "{id}: expected HourOverflow, got {ts_res:?}"
                            );
                        }
                        other => panic!("{id}: unexpected panic_kind {other}"),
                    }
                }
            }
            "extra_json" => {
                extra_json_count += 1;
                let indent = decode_hex(case["indent_hex"].as_str());
                let cur_indent = case["current_indent"].as_u64() as usize;
                let unit = decode_hex(case["name_hex"].as_str());
                let repeat = case["name_repeat"].as_u64() as usize;
                let mut name_bytes = Vec::with_capacity(unit.len() * repeat);
                for _ in 0..repeat {
                    name_bytes.extend_from_slice(&unit);
                }
                let name = String::from_utf8(name_bytes).expect("utf8 name");
                let mut state = PrettyJsonState::with_indent(&indent, cur_indent);
                let mut out = prefix.clone();

                if status == "ok" {
                    let valid_until = ts_res.unwrap_or_else(|e| panic!("{id}: unexpected err {e}"));
                    let agent = ExtraAgent {
                        name,
                        valid_until,
                        address,
                    };
                    serialize_extra_agent_pretty_json_into(&agent, &mut state, &mut out)
                        .unwrap_or_else(|e| panic!("{id}: serialize failed: {e}"));

                    let expected_bytes = decode_hex(expected["output_hex"].as_str());
                    assert_eq!(out, expected_bytes, "{id}: output bytes mismatch");
                    assert_eq!(
                        state.current_indent as u64,
                        expected["final_current_indent"].as_u64(),
                        "{id}: final_current_indent mismatch"
                    );
                    assert_eq!(
                        state.has_value,
                        expected["final_has_value"].as_bool(),
                        "{id}: final_has_value mismatch"
                    );
                    if prefix.is_empty() && indent == b"  " && cur_indent == 0 {
                        assert_eq!(
                            serialize_extra_agent_pretty_json(&agent).as_bytes(),
                            expected_bytes.as_slice(),
                            "{id}: convenience wrapper mismatch"
                        );
                    }
                } else {
                    assert_eq!(status, "panic", "{id}: unexpected status {status}");
                    let loc = expected["panic_location"].as_arr();
                    assert_eq!(loc.len(), 3, "{id}: panic_location must be [path, line, col]");
                    assert!(!loc[0].as_str().is_empty() && loc[1].as_u64() > 0 && loc[2].as_u64() > 0);
                    let panic_kind = expected["panic_kind"].as_str();
                    match panic_kind {
                        "add_overflow" => {
                            let agent = ExtraAgent {
                                name,
                                valid_until: ts_res.unwrap(),
                                address,
                            };
                            assert_eq!(
                                serialize_extra_agent_pretty_json_into(
                                    &agent, &mut state, &mut out
                                ),
                                Err(AgentWireError::IndentOverflow),
                                "{id}: expected IndentOverflow"
                            );
                        }
                        "bounds_check" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::InvalidPackedDate(_))),
                                "{id}: expected InvalidPackedDate, got {ts_res:?}"
                            );
                        }
                        "expect_err" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::HourOverflow(_))),
                                "{id}: expected HourOverflow, got {ts_res:?}"
                            );
                        }
                        other => panic!("{id}: unexpected panic_kind {other}"),
                    }
                }
            }
            "extra_rmp" => {
                extra_rmp_count += 1;
                let unit = decode_hex(case["name_hex"].as_str());
                let repeat = case["name_repeat"].as_u64() as usize;
                let mut name_bytes = Vec::with_capacity(unit.len() * repeat);
                for _ in 0..repeat {
                    name_bytes.extend_from_slice(&unit);
                }
                let name = String::from_utf8(name_bytes).expect("utf8 name");
                let mode = if case["struct_map"].as_bool() {
                    MsgPackStructMode::Map
                } else {
                    MsgPackStructMode::Array
                };
                let mut out = prefix.clone();

                if status == "ok" {
                    let valid_until = ts_res.unwrap_or_else(|e| panic!("{id}: unexpected err {e}"));
                    let agent = ExtraAgent {
                        name,
                        valid_until,
                        address,
                    };
                    serialize_extra_agent_msgpack_into(&agent, mode, &mut out)
                        .unwrap_or_else(|e| panic!("{id}: serialize failed: {e}"));

                    let expected_bytes = decode_hex(expected["output_hex"].as_str());
                    assert_eq!(out, expected_bytes, "{id}: output bytes mismatch");
                    assert_eq!(
                        expected["rmp_tag"].as_str(),
                        "0x8000000000000004",
                        "{id}: unexpected rmp_tag"
                    );
                    if prefix.is_empty() {
                        assert_eq!(
                            serialize_extra_agent_msgpack(&agent, mode),
                            expected_bytes,
                            "{id}: convenience wrapper mismatch"
                        );
                    }
                } else {
                    assert_eq!(status, "panic", "{id}: unexpected status {status}");
                    let loc = expected["panic_location"].as_arr();
                    assert_eq!(loc.len(), 3, "{id}: panic_location must be [path, line, col]");
                    assert!(!loc[0].as_str().is_empty() && loc[1].as_u64() > 0 && loc[2].as_u64() > 0);
                    let panic_kind = expected["panic_kind"].as_str();
                    match panic_kind {
                        "bounds_check" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::InvalidPackedDate(_))),
                                "{id}: expected InvalidPackedDate, got {ts_res:?}"
                            );
                        }
                        "unwrap_failed" => {
                            assert!(
                                matches!(ts_res, Err(AgentWireError::HourOverflow(_))),
                                "{id}: expected HourOverflow, got {ts_res:?}"
                            );
                        }
                        other => panic!("{id}: unexpected panic_kind {other}"),
                    }
                }
            }
            other => panic!("unknown vector kind {other}"),
        }
        count += 1;
    }

    assert!(main_json_count >= 16, "expected >=16 main_json vectors");
    assert!(extra_json_count >= 12, "expected >=12 extra_json vectors");
    assert!(extra_rmp_count >= 18, "expected >=18 extra_rmp vectors");
    assert_eq!(count, main_json_count + extra_json_count + extra_rmp_count);
}

#[test]
fn integration_with_agent_erase_and_hex_address() {
    let ts = AgentTimestamp::from_ymd_hms_nano(2024, 2, 29, 23, 59, 59, 1_500_000_000).unwrap();
    let (ymdf, secs, frac) = ts.raw_packed();
    let mut opaque = [0u8; 12];
    opaque[0..4].copy_from_slice(&ymdf.to_le_bytes());
    opaque[4..8].copy_from_slice(&secs.to_le_bytes());
    opaque[8..12].copy_from_slice(&frac.to_le_bytes());

    let erase_agent = EraseAgent {
        name: "trader-1".to_string(),
        opaque,
        address: [0x01; 20],
    };
    let extra = ExtraAgent::from_erase_agent(&erase_agent).unwrap();
    assert_eq!(extra.valid_until, Some(ts));
    assert_eq!(
        serialize_extra_agent_pretty_json(&extra),
        "{\n  \"n\": \"trader-1\",\n  \"v\": \"2024-02-29T23:59:60.500\",\n  \"a\": \"0x0101010101010101010101010101010101010101\"\n}"
    );

    let none_agent = EraseAgent {
        name: String::new(),
        opaque: [0u8; 12],
        address: [0x00; 20],
    };
    let extra_none = ExtraAgent::from_erase_agent(&none_agent).unwrap();
    assert_eq!(extra_none.valid_until, None);
    assert_eq!(
        &encode_hex_address(&extra_none.address),
        b"0x0000000000000000000000000000000000000000"
    );

    // Bridge Moment -> AgentTimestamp -> ISO-8601 matches calendar date.
    let m = Moment::new(738_945, 86_399, 1_500_000_000).unwrap(); // 2024-02-29
    assert_eq!(AgentTimestamp::from_moment(m), ts);
}

#[test]
fn from_ymd_hms_nano_boundary_years_and_validation() {
    use l1_shared::daycount_date::node115_date_from_ce_days;

    // Canonical #115 YearFlags parity (e.g. 2025-01-02 -> 0x00fd2029) & ISO-8601 across boundary years.
    type BoundaryCase = (i32, u8, u8, u8, u8, u8, u32, &'static str);
    let cases: &[BoundaryCase] = &[
        (-262_143, 1, 1, 0, 0, 0, 0, "-262143-01-01T00:00:00"),
        (-400, 2, 29, 12, 0, 0, 0, "-0400-02-29T12:00:00"),
        (-100, 2, 28, 0, 0, 0, 0, "-0100-02-28T00:00:00"),
        (-1, 6, 15, 8, 9, 10, 0, "-0001-06-15T08:09:10"),
        (0, 2, 29, 0, 0, 0, 0, "0000-02-29T00:00:00"),
        (1, 1, 1, 0, 0, 0, 0, "0001-01-01T00:00:00"),
        (2024, 2, 29, 23, 59, 59, 500_000_000, "2024-02-29T23:59:59.500"),
        (2025, 1, 2, 3, 4, 5, 0, "2025-01-02T03:04:05"),
        (9999, 12, 31, 23, 59, 59, 999_000_000, "9999-12-31T23:59:59.999"),
        (10_000, 3, 1, 0, 0, 0, 1_000, "+10000-03-01T00:00:00.000001"),
        (262_142, 12, 31, 23, 59, 59, 1_999_999_999, "+262142-12-31T23:59:60.999999999"),
    ];
    for &(y, mo, d, h, mi, s, ns, expected) in cases {
        let ts = AgentTimestamp::from_ymd_hms_nano(y, mo, d, h, mi, s, ns).unwrap();
        assert_eq!(ts.to_iso8601_string(), expected);
        let (ymdf, secs, frac) = ts.raw_packed();
        assert_eq!(AgentTimestamp::from_raw_packed(ymdf, secs, frac).unwrap(), ts);
        assert_eq!(secs, (h as u32) * 3600 + (mi as u32) * 60 + (s as u32));
        assert_eq!(frac, ns);
    }

    // Exact canonical ymdf spot checks against node115_date_from_ce_days.
    assert_eq!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 2, 0, 0, 0, 0).unwrap().raw_packed().0,
        0x00fd_2029
    );
    assert_eq!(
        AgentTimestamp::from_ymd_hms_nano(1, 1, 1, 0, 0, 0, 0).unwrap().raw_packed().0,
        node115_date_from_ce_days(1)
    );
    assert_eq!(
        AgentTimestamp::from_ymd_hms_nano(0, 1, 1, 0, 0, 0, 0).unwrap().raw_packed().0,
        node115_date_from_ce_days(-365)
    );

    // Invalid dates & invalid leap-second/time inputs.
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 2, 29, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { year: 2025, month: 2, day: 29 })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(-100, 2, 29, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { year: -100, month: 2, day: 29 })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(-262_144, 12, 31, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(262_143, 1, 1, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 0, 1, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 13, 1, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 0, 0, 0, 0, 0),
        Err(AgentWireError::InvalidDate { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 23, 59, 58, 1_000_000_000),
        Err(AgentWireError::InvalidTime { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 23, 59, 59, 2_000_000_000),
        Err(AgentWireError::InvalidTime { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 24, 0, 0, 0),
        Err(AgentWireError::InvalidTime { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 0, 60, 0, 0),
        Err(AgentWireError::InvalidTime { .. })
    ));
    assert!(matches!(
        AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 0, 0, 60, 0),
        Err(AgentWireError::InvalidTime { .. })
    ));
}
