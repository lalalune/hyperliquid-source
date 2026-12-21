#![forbid(unsafe_code)]
//! Differential test suite cross-checking EVERY offline-emulated `#115` vector in
//! `research/work-items/RE-011-i3917-bridge-stats-emulation-115/vectors.jsonl`
//! against `bridge::stats` (Twin A `0x5afedf0` and Twin B `0x5aff7c0`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bridge::dvs::DvsValue;
use bridge::small_map::SmallMap;
use bridge::stats::{
    update_deposit_validator_stats, BridgeStatsTwin, ValidatorCounterMap,
    BRIDGE_STATS_CALLER_LOCATION, BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A,
    BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B, BRIDGE_STATS_DVP_NONE_NICHE_TAG,
    BRIDGE_STATS_INDEXMAP_BUCKET_STRIDE, BRIDGE_STATS_INDEXMAP_COUNTER_OFFSET,
    BRIDGE_STATS_INDEXMAP_KEY_OFFSET, BRIDGE_STATS_SIGNER_COUNTER_DECREMENT,
    BRIDGE_STATS_TWIN_A_RANGE, BRIDGE_STATS_TWIN_B_RANGE,
};
use bridge::{Bridge2State, BridgeTime, EthEventId, Node115BridgeEvent};
use global_constants::ChainName;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-011-i3917-bridge-stats-emulation-115/vectors.jsonl"
);

// Minimal strict JSON parser (zero external crate dependencies).
#[derive(Debug, Clone, PartialEq)]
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
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Json::Int(n) => u64::try_from(*n).expect("u64 out of range"),
            other => panic!("expected JSON u64, got {other:?}"),
        }
    }

    fn as_i32(&self) -> i32 {
        match self {
            Json::Int(n) => i32::try_from(*n).expect("i32 out of range"),
            other => panic!("expected JSON i32, got {other:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        match self {
            Json::Int(n) => u32::try_from(*n).expect("u32 out of range"),
            other => panic!("expected JSON u32, got {other:?}"),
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
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes.get(self.pos).copied(), Some(ch));
        self.pos += 1;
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
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported escape \\{}", other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> i128 {
        self.skip_ws();
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        slice.parse::<i128>().unwrap()
    }

    fn parse_val(&mut self) -> Json {
        match self.peek().expect("unexpected EOF") {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                loop {
                    let k = self.parse_str();
                    self.expect(b':');
                    let v = self.parse_val();
                    assert!(map.insert(k, v).is_none(), "duplicate JSON key");
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Json::Obj(map);
                        }
                        other => panic!("unexpected token in object: {other:?}"),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Json::Arr(arr);
                }
                loop {
                    arr.push(self.parse_val());
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Json::Arr(arr);
                        }
                        other => panic!("unexpected token in array: {other:?}"),
                    }
                }
            }
            b'"' => Json::Str(self.parse_str()),
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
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
            b'-' | b'0'..=b'9' => Json::Int(self.parse_int()),
            other => panic!("unexpected JSON byte: {other}"),
        }
    }
}

fn parse_json_line(line: &str) -> Json {
    let mut p = Parser::new(line);
    let val = p.parse_val();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
    val
}

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2, "hex length mismatch for {s:?}");
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn parse_opt_time(val: &Json) -> Option<BridgeTime> {
    match val {
        Json::Null => None,
        Json::Arr(parts) => {
            assert_eq!(parts.len(), 3);
            Some(BridgeTime::new(
                parts[0].as_i32(),
                parts[1].as_u32(),
                parts[2].as_u32(),
            ))
        }
        other => panic!("unexpected time JSON: {other:?}"),
    }
}

fn parse_event_type(tag: u64) -> Node115BridgeEvent {
    match tag {
        0 => Node115BridgeEvent::Deposit,
        1 => Node115BridgeEvent::InvalidatedWithdrawal,
        2 => Node115BridgeEvent::RequestedWithdrawal,
        3 => Node115BridgeEvent::FinalizedWithdrawal,
        4 => Node115BridgeEvent::FinalizedValidatorSetUpdate,
        5 => Node115BridgeEvent::RequestedValidatorSetUpdateEvent,
        other => panic!("invalid event tag {other}"),
    }
}

fn parse_dvs_entries(val: &Json) -> BTreeMap<[u8; 20], DvsValue> {
    let mut map = BTreeMap::new();
    for item in val.as_arr() {
        let addr = decode_hex::<20>(item.field("addr").as_str());
        let dvs = DvsValue {
            nv: item.field("nv").as_u64(),
            ne: item.field("ne").as_u64(),
            ms: parse_opt_time(item.field("ms")),
        };
        assert!(map.insert(addr, dvs).is_none(), "duplicate dvs addr");
    }
    map
}

fn parse_ctx_vals(val: &Json) -> ValidatorCounterMap {
    let mut map = ValidatorCounterMap::new();
    for item in val.as_arr() {
        let addr = decode_hex::<20>(item.field("addr").as_str());
        let counter = item.field("counter").as_u64();
        assert!(map.insert(addr, counter).is_none(), "duplicate ctx addr");
    }
    map
}

#[test]
fn static_twin_constants_match_node115_metadata() {
    assert_eq!(BRIDGE_STATS_TWIN_A_RANGE, (0x5afedf0, 0x5aff7bd));
    assert_eq!(BRIDGE_STATS_TWIN_B_RANGE, (0x5aff7c0, 0x5b0018d));
    assert_eq!(
        BridgeStatsTwin::TwinA.fde_range(),
        BRIDGE_STATS_TWIN_A_RANGE
    );
    assert_eq!(
        BridgeStatsTwin::TwinB.fde_range(),
        BRIDGE_STATS_TWIN_B_RANGE
    );
    assert_eq!(
        BridgeStatsTwin::TwinA.ctx_indexmap_offset(),
        BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A
    );
    assert_eq!(
        BridgeStatsTwin::TwinB.ctx_indexmap_offset(),
        BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B
    );
    assert_eq!(BRIDGE_STATS_CTX_INDEXMAP_OFFSET_A, 0x14d8);
    assert_eq!(BRIDGE_STATS_CTX_INDEXMAP_OFFSET_B, 0x968);
    assert_eq!(BRIDGE_STATS_INDEXMAP_BUCKET_STRIDE, 0x60);
    assert_eq!(BRIDGE_STATS_INDEXMAP_COUNTER_OFFSET, 0x10);
    assert_eq!(BRIDGE_STATS_INDEXMAP_KEY_OFFSET, 0x48);
    assert_eq!(BRIDGE_STATS_SIGNER_COUNTER_DECREMENT, 2);
    assert_eq!(BRIDGE_STATS_CALLER_LOCATION, ("l1/src/bridge2.rs", 477, 60));
    assert_eq!(BRIDGE_STATS_DVP_NONE_NICHE_TAG, 6);
}

#[test]
fn every_emulated_vector_matches_rust_reconstruction() {
    let lines: Vec<&str> = VECTORS_JSONL
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(
        lines.len() >= 30,
        "expected >=30 vectors, got {}",
        lines.len()
    );

    let mut twin_a_count = 0usize;
    let mut twin_b_count = 0usize;
    let mut seen_poisons = BTreeSet::new();

    for line in lines {
        let row = parse_json_line(line);
        let id = row.field("id").as_str();
        let twin = match row.field("twin").as_str() {
            "A" => {
                twin_a_count += 1;
                BridgeStatsTwin::TwinA
            }
            "B" => {
                twin_b_count += 1;
                BridgeStatsTwin::TwinB
            }
            other => panic!("{id}: unknown twin {other:?}"),
        };
        assert_eq!(
            row.field("entry_va").as_str(),
            format!("{:#x}", twin.fde_range().0),
            "{id}: entry_va mismatch"
        );
        assert_eq!(
            row.field("ctx_indexmap_offset").as_str(),
            format!("{:#x}", twin.ctx_indexmap_offset()),
            "{id}: ctx_indexmap_offset mismatch"
        );
        seen_poisons.insert(row.field("poison_byte").as_u64());

        let initial_lfd = parse_opt_time(row.field("initial_lfd"));
        let initial_dvs_map = parse_dvs_entries(row.field("initial_dvs"));
        let all_members: BTreeSet<[u8; 20]> = row
            .field("all_members")
            .as_arr()
            .iter()
            .map(|a| decode_hex::<20>(a.as_str()))
            .collect();
        let initial_ctx = parse_ctx_vals(row.field("initial_ctx_vals"));

        let mut pop_events: VecDeque<(BridgeTime, EthEventId)> = VecDeque::new();
        let mut signer_results: VecDeque<(EthEventId, Option<BTreeSet<[u8; 20]>>)> =
            VecDeque::new();
        for ev in row.field("events").as_arr() {
            let ts = parse_opt_time(ev.field("ts")).expect("event ts must be non-null");
            let eth_id = EthEventId {
                block_number: ev.field("block_number").as_u64(),
                t: ev.field("t").as_u64(),
                event_type: parse_event_type(ev.field("event_tag").as_u64()),
                log_index: ev.field("log_index").as_u64(),
                tx_hash: decode_hex::<32>(ev.field("tx_hash").as_str()),
            };
            let signers = match ev.field("signers") {
                Json::Null => None,
                Json::Arr(arr) => Some(
                    arr.iter()
                        .map(|s| decode_hex::<20>(s.as_str()))
                        .collect::<BTreeSet<[u8; 20]>>(),
                ),
                other => panic!("{id}: unexpected signers JSON {other:?}"),
            };
            pop_events.push_back((ts, eth_id));
            signer_results.push_back((eth_id, signers));
        }

        let expected_lfd = parse_opt_time(row.field("expected_lfd"));
        let expected_dvs = parse_dvs_entries(row.field("expected_dvs"));
        let expected_ctx = parse_ctx_vals(row.field("expected_ctx_vals"));
        let expected_events_popped =
            usize::try_from(row.field("expected_take_signers_calls").as_u64()).unwrap();

        // Test BOTH SmallMap::Flat and SmallMap::Tree forms, plus Bridge2State wrapper.
        for use_tree in [false, true] {
            let mut dvs: SmallMap<[u8; 20], DvsValue> = if use_tree {
                SmallMap::Tree(initial_dvs_map.clone())
            } else {
                SmallMap::Flat(initial_dvs_map.iter().map(|(&k, &v)| (k, v)).collect())
            };
            let mut lfd = initial_lfd;
            let mut ctx = initial_ctx.clone();
            let mut pending_pops = pop_events.clone();
            let mut pending_signers = signer_results.clone();

            let summary = update_deposit_validator_stats(
                &mut dvs,
                &mut lfd,
                &all_members,
                &mut ctx,
                || pending_pops.pop_front(),
                |event| {
                    let (expected_ev, signers) =
                        pending_signers.pop_front().expect("pop before take");
                    assert_eq!(event, &expected_ev, "{id}: event passed to take_signers");
                    signers
                },
            );

            assert!(pending_signers.is_empty(), "{id}: unconsumed signers");
            assert_eq!(
                summary.events_popped, expected_events_popped,
                "{id} (tree={use_tree}): events_popped"
            );
            assert_eq!(lfd, expected_lfd, "{id} (tree={use_tree}): lfd mismatch");
            let actual_dvs: BTreeMap<[u8; 20], DvsValue> =
                dvs.iter().map(|(&k, &v)| (k, v)).collect();
            assert_eq!(
                actual_dvs, expected_dvs,
                "{id} (tree={use_tree}): dvs mismatch"
            );
            assert_eq!(
                ctx, expected_ctx,
                "{id} (tree={use_tree}): ctx vals mismatch"
            );
        }

        // Also exercise Bridge2State::update_deposit_validator_stats directly.
        let mut state = Bridge2State::new(ChainName::Mainnet, [0x11; 20]);
        state.dvs = SmallMap::Flat(initial_dvs_map.iter().map(|(&k, &v)| (k, v)).collect());
        state.lfd = initial_lfd;
        let mut ctx = initial_ctx;
        let mut pending_pops = pop_events;
        let mut pending_signers = signer_results;
        state.update_deposit_validator_stats(
            &all_members,
            &mut ctx,
            || pending_pops.pop_front(),
            |event| {
                let (expected_ev, signers) = pending_signers.pop_front().expect("pop before take");
                assert_eq!(event, &expected_ev, "{id}: state event mismatch");
                signers
            },
        );
        assert!(pending_signers.is_empty(), "{id}: state unconsumed signers");
        assert_eq!(state.lfd, expected_lfd, "{id}: Bridge2State lfd mismatch");
        let state_dvs: BTreeMap<[u8; 20], DvsValue> =
            state.dvs.iter().map(|(&k, &v)| (k, v)).collect();
        assert_eq!(state_dvs, expected_dvs, "{id}: Bridge2State dvs mismatch");
        assert_eq!(ctx, expected_ctx, "{id}: Bridge2State ctx mismatch");
    }

    assert!(
        twin_a_count >= 15,
        "expected >=15 Twin A vectors, got {twin_a_count}"
    );
    assert!(
        twin_b_count >= 15,
        "expected >=15 Twin B vectors, got {twin_b_count}"
    );
    assert_eq!(
        seen_poisons,
        BTreeSet::from([0x00, 0xA5, 0xCC]),
        "vectors must cover 0x00, 0xA5, 0xCC poison bytes"
    );
}
