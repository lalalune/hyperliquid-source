//! Differential cross-check of pure-Rust `l1_shared::agent_tracker` against every offline
//! `#115` `tools/x86_115.py` emulated vector in
//! `research/work-items/RE-010-i3914-agent-tracker-emulation-115/vectors.jsonl`.
//!
//! Zero external crates: uses a strict JSONL parser in pure `std`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use l1_shared::agent_tracker::{
    add_six_seconds, cmp_timestamp, max_timestamp, AgentTracker, NamedApprovalOutcome,
    PendingRemoval, PrimaryApprovalOutcome, MAX_EXTRA_AGENT_NAME_LEN, MIN_EXTRA_AGENT_NAME_LEN,
    STATUS_INVALID_AGENT_NAME_LEN, STATUS_NAMED_AGENT_ALREADY_USED, STATUS_OK,
    STATUS_PRIMARY_AGENT_ALREADY_USED, STATUS_TOO_MANY_EXTRA_AGENTS, UNLIMITED_EXTRA_AGENT_OWNERS,
};
use l1_shared::agent_wire::{
    serialize_extra_agent_msgpack, serialize_extra_agent_pretty_json,
    serialize_main_agent_pretty_json, AgentTimestamp, ExtraAgent, MainAgent, MsgPackStructMode,
};
use l1_shared::Address;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-010-i3914-agent-tracker-emulation-115/vectors.jsonl"
);

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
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

    fn as_opt_u64(&self) -> Option<u64> {
        match self {
            JsonVal::Null => None,
            JsonVal::U64(v) => Some(*v),
            other => panic!("expected null or u64, got {other:?}"),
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
            assert!(
                b != b'\\' && b < 0x80,
                "unexpected escaped/non-ASCII byte 0x{b:02x}"
            );
            out.push(b as char);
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

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex char 0x{other:02x}"),
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        out.push((hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]));
    }
    out
}

fn decode_addr(s: &str) -> Address {
    let raw = decode_hex(s);
    assert_eq!(raw.len(), 20, "address must be 20 bytes");
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&raw);
    addr
}

fn decode_ts(val: &JsonVal) -> AgentTimestamp {
    let arr = val.as_arr();
    assert_eq!(arr.len(), 3, "timestamp must be [ymdf, secs, frac]");
    AgentTimestamp::from_raw_packed(
        arr[0].as_u64() as u32,
        arr[1].as_u64() as u32,
        arr[2].as_u64() as u32,
    )
    .expect("valid packed AgentTimestamp")
}

fn decode_opt_ts(val: &JsonVal) -> Option<AgentTimestamp> {
    match val {
        JsonVal::Null => None,
        JsonVal::Arr(_) => Some(decode_ts(val)),
        other => panic!("expected null or timestamp array, got {other:?}"),
    }
}

fn decode_a2u(val: &JsonVal) -> Vec<(Address, Address)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let pair = row.as_arr();
            assert_eq!(pair.len(), 2);
            (decode_addr(pair[0].as_str()), decode_addr(pair[1].as_str()))
        })
        .collect()
}

fn decode_pending(val: &JsonVal) -> Vec<(Address, BTreeSet<PendingRemoval>)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let pair = row.as_arr();
            assert_eq!(pair.len(), 2);
            let owner = decode_addr(pair[0].as_str());
            let set = pair[1]
                .as_arr()
                .iter()
                .map(|entry| {
                    let kv = entry.as_arr();
                    assert_eq!(kv.len(), 2);
                    PendingRemoval {
                        agent: decode_addr(kv[0].as_str()),
                        remove_at: decode_ts(&kv[1]),
                    }
                })
                .collect();
            (owner, set)
        })
        .collect()
}

fn decode_nonces(val: &JsonVal) -> Vec<(Address, VecDeque<u64>)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let pair = row.as_arr();
            assert_eq!(pair.len(), 2);
            let key = decode_addr(pair[0].as_str());
            let vals = pair[1].as_arr().iter().map(JsonVal::as_u64).collect();
            (key, vals)
        })
        .collect()
}

fn decode_primary(val: &JsonVal) -> Vec<(Address, MainAgent)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let tri = row.as_arr();
            assert_eq!(tri.len(), 3);
            (
                decode_addr(tri[0].as_str()),
                MainAgent {
                    address: decode_addr(tri[1].as_str()),
                    valid_until: decode_opt_ts(&tri[2]),
                },
            )
        })
        .collect()
}

fn decode_named(val: &JsonVal) -> Vec<(Address, Vec<ExtraAgent>)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let pair = row.as_arr();
            assert_eq!(pair.len(), 2);
            let owner = decode_addr(pair[0].as_str());
            let agents = pair[1]
                .as_arr()
                .iter()
                .map(|item| {
                    let tri = item.as_arr();
                    assert_eq!(tri.len(), 3);
                    let name =
                        String::from_utf8(decode_hex(tri[0].as_str())).expect("valid utf8 name");
                    ExtraAgent {
                        name,
                        address: decode_addr(tri[1].as_str()),
                        valid_until: decode_opt_ts(&tri[2]),
                    }
                })
                .collect();
            (owner, agents)
        })
        .collect()
}

#[test]
fn replay_all_node115_agent_tracker_vectors() {
    let mut total = 0usize;
    let mut exp_count = 0usize;
    let mut pri_count = 0usize;
    let mut nam_count = 0usize;

    for line in VECTORS_JSONL.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut p = Parser::new(line);
        let root = p.parse_val();
        p.skip_ws();
        assert_eq!(p.pos, line.len(), "trailing bytes on vector line");

        let obj = root.as_obj();
        let case = obj["case"].as_obj();
        let expected = obj["expected"].as_obj();
        let id = case["id"].as_str();
        let kind = case["kind"].as_str();
        assert_eq!(expected["status"].as_str(), "ok", "{id}: expected ok");
        let now = decode_ts(&case["now"]);

        match kind {
            "expire_pending" => {
                exp_count += 1;
                let mut tracker = AgentTracker {
                    agent_to_user: decode_a2u(&case["a2u"]),
                    nonces: decode_nonces(&case["nonces"]),
                    pending: decode_pending(&case["pending"]),
                    ..AgentTracker::new()
                };
                let protected: BTreeSet<Address> = case["protected"]
                    .as_arr()
                    .iter()
                    .map(|v| decode_addr(v.as_str()))
                    .collect();

                tracker.expire_pending(now, &protected);

                assert_eq!(
                    tracker.pending,
                    decode_pending(&expected["pending"]),
                    "{id}: pending mismatch"
                );
                assert_eq!(
                    tracker.agent_to_user,
                    decode_a2u(&expected["a2u"]),
                    "{id}: agent_to_user mismatch"
                );
                assert_eq!(
                    tracker.nonces,
                    decode_nonces(&expected["nonces"]),
                    "{id}: nonces mismatch"
                );
            }
            "approve_primary" => {
                pri_count += 1;
                let mut tracker = AgentTracker {
                    user_to_main_agent: decode_primary(&case["primary"]),
                    agent_to_user: decode_a2u(&case["a2u"]),
                    pending: decode_pending(&case["pending"]),
                    ..AgentTracker::new()
                };
                let owner = decode_addr(case["owner"].as_str());
                let next = MainAgent {
                    address: decode_addr(case["next_address"].as_str()),
                    valid_until: decode_opt_ts(&case["next_valid_until"]),
                };

                let outcome = tracker.approve_primary(owner, now, next);
                let exp_code = expected["code"].as_u64() as u16;
                assert_eq!(outcome.status_code(), exp_code, "{id}: status mismatch");
                match exp_code {
                    STATUS_OK => assert_eq!(outcome, PrimaryApprovalOutcome::Approved, "{id}"),
                    STATUS_PRIMARY_AGENT_ALREADY_USED => {
                        assert_eq!(outcome, PrimaryApprovalOutcome::AgentAlreadyUsed, "{id}");
                    }
                    other => panic!("{id}: unexpected primary status 0x{other:04x}"),
                }

                assert_eq!(
                    tracker.user_to_main_agent,
                    decode_primary(&expected["primary"]),
                    "{id}: primary mismatch"
                );
                assert_eq!(
                    tracker.agent_to_user,
                    decode_a2u(&expected["a2u"]),
                    "{id}: agent_to_user mismatch"
                );
                assert_eq!(
                    tracker.pending,
                    decode_pending(&expected["pending"]),
                    "{id}: pending mismatch"
                );
            }
            "approve_named" => {
                nam_count += 1;
                let mut tracker = AgentTracker {
                    user_to_extra_agents: decode_named(&case["named"]),
                    agent_to_user: decode_a2u(&case["a2u"]),
                    pending: decode_pending(&case["pending"]),
                    ..AgentTracker::new()
                };
                let owner = decode_addr(case["owner"].as_str());
                let name = String::from_utf8(decode_hex(case["name_hex"].as_str()))
                    .expect("valid utf8 name");
                let agent = ExtraAgent {
                    name,
                    address: decode_addr(case["next_address"].as_str()),
                    valid_until: decode_opt_ts(&case["next_valid_until"]),
                };
                let bonus = case["bonus"].as_u64();

                let outcome = tracker.approve_named(owner, now, agent, bonus);
                let exp_code = expected["code"].as_u64() as u16;
                let exp_max = expected["max_allowed"].as_opt_u64();
                assert_eq!(outcome.status_code(), exp_code, "{id}: status mismatch");
                assert_eq!(outcome.max_allowed(), exp_max, "{id}: max_allowed mismatch");
                match exp_code {
                    STATUS_OK => assert_eq!(outcome, NamedApprovalOutcome::Approved, "{id}"),
                    STATUS_INVALID_AGENT_NAME_LEN => {
                        assert_eq!(outcome, NamedApprovalOutcome::InvalidNameLength, "{id}");
                    }
                    STATUS_NAMED_AGENT_ALREADY_USED => {
                        assert_eq!(outcome, NamedApprovalOutcome::AgentAlreadyUsed, "{id}");
                    }
                    STATUS_TOO_MANY_EXTRA_AGENTS => assert_eq!(
                        outcome,
                        NamedApprovalOutcome::TooManyExtraAgents {
                            max_allowed: exp_max.expect("0x5a carries max_allowed"),
                        },
                        "{id}"
                    ),
                    other => panic!("{id}: unexpected named status 0x{other:04x}"),
                }

                assert_eq!(
                    tracker.user_to_extra_agents,
                    decode_named(&expected["named"]),
                    "{id}: named mismatch"
                );
                assert_eq!(
                    tracker.agent_to_user,
                    decode_a2u(&expected["a2u"]),
                    "{id}: agent_to_user mismatch"
                );
                assert_eq!(
                    tracker.pending,
                    decode_pending(&expected["pending"]),
                    "{id}: pending mismatch"
                );
            }
            other => panic!("unknown vector kind {other}"),
        }
        total += 1;
    }

    assert_eq!(exp_count, 22, "expected 22 expire_pending vectors");
    assert_eq!(pri_count, 22, "expected 22 approve_primary vectors");
    assert_eq!(nam_count, 28, "expected 28 approve_named vectors");
    assert_eq!(total, 72, "expected 72 total vectors");
}

#[test]
fn integration_constants_helpers_and_agent_wire_roundtrip() {
    assert_eq!(MIN_EXTRA_AGENT_NAME_LEN, 1);
    assert_eq!(MAX_EXTRA_AGENT_NAME_LEN, 16);
    assert_eq!(UNLIMITED_EXTRA_AGENT_OWNERS.len(), 3);
    for owner in &UNLIMITED_EXTRA_AGENT_OWNERS {
        assert!(AgentTracker::is_unlimited_extra_agent_owner(owner));
    }
    assert!(!AgentTracker::is_unlimited_extra_agent_owner(&[0u8; 20]));

    let neg = AgentTimestamp::from_ymd_hms_nano(-100, 1, 1, 0, 0, 0, 0).unwrap();
    let pos = AgentTimestamp::from_ymd_hms_nano(2025, 1, 1, 0, 0, 0, 0).unwrap();
    assert_eq!(cmp_timestamp(neg, pos), core::cmp::Ordering::Less);
    assert_eq!(
        add_six_seconds(AgentTimestamp::from_ymd_hms_nano(262_142, 12, 31, 23, 59, 54, 0).unwrap()),
        max_timestamp()
    );

    let mut tracker = AgentTracker::new();
    let owner = [0x42; 20];
    let now = AgentTimestamp::from_ymd_hms_nano(2025, 3, 15, 10, 0, 0, 0).unwrap();
    let exp = AgentTimestamp::from_ymd_hms_nano(2025, 9, 1, 0, 0, 0, 0).unwrap();

    assert_eq!(
        tracker.approve_primary(
            owner,
            now,
            MainAgent {
                valid_until: Some(exp),
                address: [0xaa; 20],
            }
        ),
        PrimaryApprovalOutcome::Approved
    );
    assert_eq!(
        tracker.approve_named(
            owner,
            now,
            ExtraAgent {
                name: "mm-bot".to_string(),
                valid_until: Some(exp),
                address: [0xbb; 20],
            },
            0
        ),
        NamedApprovalOutcome::Approved
    );
    assert!(tracker.nonces_for_agent(&[0xaa; 20]).is_none());

    let main_json = serialize_main_agent_pretty_json(tracker.main_agent(&owner).unwrap());
    assert!(main_json.contains("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    let extra = &tracker.extra_agents(&owner).unwrap()[0];
    let extra_json = serialize_extra_agent_pretty_json(extra);
    assert!(extra_json.contains("\"n\": \"mm-bot\""));
    let rmp_map = serialize_extra_agent_msgpack(extra, MsgPackStructMode::Map);
    assert_eq!(rmp_map[0], 0x83);
}

#[test]
fn named_agent_cap_only_exempts_the_three_inline_nonce_keys() {
    use l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES;

    // #115 reads the same keys as 16 + 4 bytes at 0x3be761e and
    // as two aligned comparison operands at 0x4228356.
    let table = include_bytes!(
        "../../../research/work-items/RE-010-i3914-agent-owner-table/owners.bin"
    );
    assert_eq!(UNLIMITED_EXTRA_AGENT_OWNERS.as_flattened(), table);
    assert_eq!(&EXPANDED_WINDOW_ADDRESSES[16..], &UNLIMITED_EXTRA_AGENT_OWNERS);
    let now = AgentTimestamp::from_ymd_hms_nano(2025, 3, 15, 10, 0, 0, 0).unwrap();
    let check_cap = |owner, exempt: bool| {
        let mut tracker = AgentTracker::new();
        for i in 0..4 {
            let agent = ExtraAgent {
                name: format!("agent-{i}"),
                valid_until: None,
                address: [i + 1; 20],
            };
            let expected = if i == 3 && !exempt {
                NamedApprovalOutcome::TooManyExtraAgents { max_allowed: 3 }
            } else {
                NamedApprovalOutcome::Approved
            };
            assert_eq!(tracker.approve_named(owner, now, agent, 0), expected);
        }
        let count = if exempt { 4 } else { 3 };
        assert_eq!(tracker.user_to_extra_agents[0].1.len(), count);
        assert_eq!(tracker.agent_to_user.len(), count);
    };
    for (i, owner) in EXPANDED_WINDOW_ADDRESSES.into_iter().enumerate() {
        check_cap(owner, i >= 16);
    }
    for owner in UNLIMITED_EXTRA_AGENT_OWNERS {
        for i in 0..20 {
            let mut altered = owner;
            altered[i] ^= 1;
            check_cap(altered, false);
        }
    }
}
