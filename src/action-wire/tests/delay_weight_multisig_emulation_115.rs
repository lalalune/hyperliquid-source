//! Differential cross-check of all offline `#115`-emulated vectors in
//! `research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/vectors.jsonl`
//! against `src/action-wire` (`delay`, `replay::ActionWeight`, and `user::NamedAction`
//! MultiSig prechecks).
//!
//! Zero external crates: uses a tiny self-contained JSONL parser and pure-Rust
//! deterministic secp256k1 fixture matching the `#115` emulation leaf contract.

#![forbid(unsafe_code)]

use action_wire::{
    delay::{batch_modify_alo_only, classify, DelayConfig, ModifyWire, OrderWire, Payload, Timing},
    eip712::ChainSelector,
    error_display::ACTION_SUCCESS_TAG,
    keccak256,
    recover::Secp256k1,
    replay::ActionWeight,
    user::{MultiSigAccount, MultiSigEnvelope, MultiSigPayload, MultiSigState, NamedAction},
    variants::tag_to_index,
    ActionContext, Address,
};
use std::cell::Cell;
use std::collections::BTreeMap;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/vectors.jsonl"
);
const NAMED_WIRE_TSV: &str =
    include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv");

const USER_ADDR: Address = [33u8; 20];

// ---------------- Minimal Zero-Dependency JSON Parser ----------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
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

    fn get(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }

    fn get_opt(&self, key: &str) -> Option<&Json> {
        self.as_obj().get(key)
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_opt_str(&self) -> Option<&str> {
        match self {
            Json::Null => None,
            Json::Str(s) => Some(s),
            other => panic!("expected JSON null/string, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Json::Int(v) => u64::try_from(*v).expect("u64 out of range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Json::Int(v) => i64::try_from(*v).expect("i64 out of range"),
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_opt_u64(&self) -> Option<u64> {
        match self {
            Json::Null => None,
            Json::Int(v) => Some(u64::try_from(*v).expect("u64 out of range")),
            other => panic!("expected JSON null/int, got {other:?}"),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Json::Float(v) => *v,
            Json::Int(v) => *v as f64,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Json {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let v = p.value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON");
        v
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
            _ => self.number(),
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.bytes[self.pos] != b'"' {
            let b = self.bytes[self.pos];
            self.pos += 1;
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
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        self.pos += 1;
        out
    }

    fn number(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' => {
                    is_float = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if is_float {
            Json::Float(s.parse().unwrap())
        } else {
            Json::Int(s.parse().unwrap())
        }
    }

    fn array(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'[');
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
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                other => panic!("unexpected array char {}", other as char),
            }
        }
    }

    fn object(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.string();
            self.skip_ws();
            assert_eq!(self.bytes[self.pos], b':');
            self.pos += 1;
            let v = self.value();
            map.insert(k, v);
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                other => panic!("unexpected object char {}", other as char),
            }
        }
    }
}

// ---------------- Helpers ----------------

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn key_addr(k: u8) -> Address {
    keccak256(&[k; 64])[12..].try_into().unwrap()
}

fn make_order_wire(kind: u8, tif: u8, asset: u32) -> OrderWire {
    let mut raw = [0u8; 56];
    raw[0] = tif;
    raw[9] = kind;
    raw[32..36].copy_from_slice(&asset.to_le_bytes());
    OrderWire(raw)
}

fn expand_order_rows(case: &Json) -> Vec<OrderWire> {
    if let Some(rep) = case.get_opt("alo_repeat") {
        let n = rep.as_u64() as usize;
        let mut rows = vec![make_order_wire(2, 0, 42); n];
        if case.get_opt("last_non_alo").is_some_and(Json::as_bool) {
            rows[n - 1] = make_order_wire(2, 1, 42);
        }
        return rows;
    }
    case.get("rows")
        .as_arr()
        .iter()
        .map(|r| {
            let a = r.as_arr();
            make_order_wire(a[0].as_u64() as u8, a[1].as_u64() as u8, a[2].as_u64() as u32)
        })
        .collect()
}

fn named_wire_table() -> BTreeMap<usize, Vec<u8>> {
    let mut out = BTreeMap::new();
    for line in NAMED_WIRE_TSV.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        let idx: usize = cols[0].parse().unwrap();
        let case_id: usize = cols[2].parse().unwrap();
        let want_case = if idx == 40 { 3 } else { 0 };
        if case_id == want_case {
            out.insert(idx, decode_hex(cols[4]));
        }
    }
    assert_eq!(out.len(), 92, "expected all 92 named wire action entries");
    out
}

fn make_sig(k: u8) -> [u8; 65] {
    let mut sig = [0u8; 65];
    sig[0] = k;
    sig[32..34].copy_from_slice(&[0x34, 0x12]);
    sig[64] = if k == 0xFE { 34 } else { 27 };
    sig
}

struct StubState {
    expected_outer: Address,
    has_account: bool,
    is_l1_user: bool,
    has_alias: bool,
    alias_target: Address,
    authorized: Vec<Address>,
    threshold: u64,
}

impl MultiSigState for StubState {
    fn account(&self, multi_sig_user: Address) -> Option<MultiSigAccount<'_>> {
        assert_eq!(multi_sig_user, USER_ADDR);
        self.has_account.then_some(MultiSigAccount {
            authorized: &self.authorized,
            threshold: self.threshold,
        })
    }

    fn is_l1_user(&self, signer: Address) -> bool {
        assert_eq!(signer, self.expected_outer);
        self.is_l1_user
    }

    fn resolve_known_user(&self, signer: Address) -> Option<Address> {
        assert_eq!(signer, self.expected_outer);
        self.has_alias.then_some(self.alias_target)
    }
}

#[derive(Default)]
struct StubCurve(Cell<usize>);

impl Secp256k1 for StubCurve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, _digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert_eq!(&r[..31], &[0; 31]);
        assert_eq!(&s[..30], &[0; 30]);
        assert_eq!(&s[30..], &[0x12, 0x34]);
        assert_eq!(id, 0);
        self.0.set(self.0.get() + 1);
        (r[31] != 0).then_some([r[31]; 64])
    }
}

// ---------------- Cross-Check Runners ----------------

fn check_delay_cancel(case: &Json, expected: &Json) {
    let id = case.get("id").as_str();
    let tag = case.get("tag").as_u64();
    let idx = tag_to_index(tag).expect("valid action tag");
    let wrappers = case.get("wrappers").as_u64() as usize;
    let flag = case.get("flag").as_bool();
    let cfg = DelayConfig {
        cap_priority: case.get("cap").as_bool(),
        minimum_delay: case.get("low").as_f64(),
        default_delay: case.get("high").as_f64(),
        maximum_priority: case.get("maximum").as_f64(),
    };
    let orders = expand_order_rows(case);
    let modifies: Vec<ModifyWire> = orders
        .iter()
        .map(|&order| ModifyWire {
            prefix: [0u8; 24],
            order,
        })
        .collect();
    let (timing, payload) = match idx {
        2 => (
            Timing::BatchModify {
                rows: &modifies,
                use_default: flag,
            },
            Payload::BatchModify(&modifies),
        ),
        3 | 4 => (Timing::Cancel { immediate: flag }, Payload::None),
        12 => (
            Timing::Modify {
                row: &modifies[0],
                use_default: flag,
            },
            Payload::Modify(&modifies[0]),
        ),
        14 => (
            Timing::Order {
                rows: &orders,
                grouping: case.get("group").as_u64() as u8,
                priority: case.get("priority").as_u64() as u32,
            },
            Payload::Order(&orders),
        ),
        _ => (Timing::Plain, Payload::None),
    };

    let mut delay_res = cfg.seconds(tag, timing).expect("delay result");
    let mut cls = classify(tag, payload).expect("classification");
    for _ in 0..wrappers {
        delay_res = cfg.seconds(0xBA, Timing::MultiSig(delay_res)).unwrap();
        cls = classify(0xBA, Payload::MultiSig(cls)).unwrap();
    }

    assert_eq!(cls.is_cancel, expected.get("is_cancel").as_bool(), "{id}");
    let got_tag = match delay_res {
        Ok(_) => ACTION_SUCCESS_TAG,
        Err(e) => e as u16,
    };
    assert_eq!(u64::from(got_tag), expected.get("tag").as_u64(), "{id}");
    if let Ok(secs) = delay_res {
        let want_bits = u64::from_str_radix(expected.get("seconds_bits").as_str(), 16).unwrap();
        assert_eq!(secs.to_bits(), want_bits, "{id}");
    } else {
        assert!(expected.get("seconds_bits").as_opt_str().is_none(), "{id}");
    }
}

fn check_batch_modify_direct(case: &Json, expected: &Json) {
    let id = case.get("id").as_str();
    let flag = case.get("flag").as_bool();
    let high = case.get("high").as_f64();
    let orders = expand_order_rows(case);
    let modifies: Vec<ModifyWire> = orders
        .iter()
        .map(|&order| ModifyWire {
            prefix: [0x5Au8; 24],
            order,
        })
        .collect();
    let cfg = DelayConfig {
        cap_priority: false,
        minimum_delay: 0.1,
        default_delay: high,
        maximum_priority: 1.0,
    };
    let res = cfg
        .seconds(
            0x86 + 2,
            Timing::BatchModify {
                rows: &modifies,
                use_default: flag,
            },
        )
        .unwrap();
    let got_tag = match res {
        Ok(_) => ACTION_SUCCESS_TAG,
        Err(e) => e as u16,
    };
    assert_eq!(u64::from(got_tag), expected.get("tag").as_u64(), "{id}");
    if let Ok(secs) = res {
        let want_bits = u64::from_str_radix(expected.get("seconds_bits").as_str(), 16).unwrap();
        assert_eq!(secs.to_bits(), want_bits, "{id}");
    }
    // Cross-check batch_modify_alo_only predicate on non-default path:
    // empty rows differ (batch_modify_alo_only requires non-empty; delay returns 0.0).
    let expected_alo = !modifies.is_empty()
        && modifies.len() <= 10_000
        && modifies.iter().all(|m| m.order.is_alo());
    assert_eq!(batch_modify_alo_only(&modifies), expected_alo, "{id}");
}

fn check_action_weight(case: &Json, expected: &Json) {
    let id = case.get("id").as_str();
    let tag = case.get("tag").as_u64();
    let idx = tag_to_index(tag).expect("valid action tag");
    let mut raw = [0u8; 72];
    raw[0..8].copy_from_slice(&tag.to_le_bytes());
    match idx {
        2 | 3 | 4 | 14 => {
            raw[0x18..0x20].copy_from_slice(&case.get("w18").as_u64().to_le_bytes());
        }
        24 => {
            raw[0x20..0x28].copy_from_slice(&case.get("w20").as_u64().to_le_bytes());
            raw[0x40..0x48].copy_from_slice(&case.get("w40").as_u64().to_le_bytes());
        }
        68 => {
            raw[8] = case.get("hip_tag").as_u64() as u8;
            raw[0x10..0x18].copy_from_slice(&case.get("hip_niche").as_u64().to_le_bytes());
            raw[0x20..0x28].copy_from_slice(&case.get("w20").as_u64().to_le_bytes());
            raw[0x28..0x30].copy_from_slice(&case.get("w28").as_u64().to_le_bytes());
            raw[0x30..0x38].copy_from_slice(&case.get("w30").as_u64().to_le_bytes());
        }
        _ => {}
    }

    let mut weight = ActionWeight::from_record(&raw, None).expect("base weight");
    for sigs_j in case.get("wrappers").as_arr() {
        let sigs = sigs_j.as_u64();
        let mut wrap_raw = [0u8; 72];
        wrap_raw[0..8].copy_from_slice(&0xBAu64.to_le_bytes());
        wrap_raw[0x18..0x20].copy_from_slice(&sigs.to_le_bytes());
        let via_record = ActionWeight::from_record(&wrap_raw, Some(weight)).expect("wrap weight");
        let via_method = weight.multi_sig(sigs);
        assert_eq!(via_record, via_method, "{id}");
        weight = via_record;
    }

    assert_eq!(weight.get(), expected.get("weight").as_u64(), "{id}");
}

fn check_multisig_precheck(
    case: &Json,
    expected: &Json,
    named_table: &BTreeMap<usize, Vec<u8>>,
) {
    let id = case.get("id").as_str();
    let inner_tag = case.get("inner_tag").as_u64();
    let inner_idx = tag_to_index(inner_tag).expect("valid inner tag");
    let inner_wire = &named_table[&inner_idx];

    let sig_keys: Vec<u8> = case
        .get("sig_keys")
        .as_arr()
        .iter()
        .map(|v| v.as_u64() as u8)
        .collect();
    let sigs: Vec<[u8; 65]> = sig_keys.iter().copied().map(make_sig).collect();
    let outer_addr = key_addr(case.get("outer_key").as_u64() as u8);
    let mut auth_signer = outer_addr;
    let flip = case.get("flip_byte").as_i64();
    if flip >= 0 {
        auth_signer[flip as usize] ^= 1;
    }

    let envelope = MultiSigEnvelope {
        signature_chain_id_le: std::array::from_fn(|i| i as u8 + 1),
        signatures: &sigs,
        payload: MultiSigPayload {
            payload_multi_sig_user: USER_ADDR,
            outer_signer: outer_addr,
        },
        msgpack_action: inner_wire,
    };
    let wire = envelope.encode().expect("encode MultiSigEnvelope");
    let outer = NamedAction::parse(&wire).expect("parse MultiSig NamedAction");

    let ctx = ActionContext {
        chain: match case.get("chain").as_str() {
            "mainnet" => ChainSelector::Mainnet,
            "testnet" => ChainSelector::Testnet,
            other => panic!("unknown chain {other}"),
        },
        nonce: case.get("nonce").as_u64(),
        vault_address: case.get("has_vault").as_bool().then_some([3u8; 20]),
        expires_after: case.get("expires_after").as_opt_u64(),
    };

    let state = StubState {
        expected_outer: outer_addr,
        has_account: case.get("has_account").as_bool(),
        is_l1_user: case.get("is_l1_user").as_bool(),
        has_alias: case.get("has_alias").as_bool(),
        alias_target: key_addr(case.get("alias_target").as_u64() as u8),
        authorized: case
            .get("authorized_keys")
            .as_arr()
            .iter()
            .map(|v| key_addr(v.as_u64() as u8))
            .collect(),
        threshold: case.get("threshold").as_u64(),
    };
    let curve = StubCurve::default();
    let res = outer.check_multi_sig_payload(&ctx, &curve, auth_signer, &state);

    let want_status = expected.get("status").as_u64() as u16;
    match res {
        Ok(user) => {
            assert_eq!(want_status, ACTION_SUCCESS_TAG, "{id}");
            assert_eq!(
                encode_hex(&user),
                expected.get("user_hex").as_str(),
                "{id}"
            );
        }
        Err(err) => {
            assert_eq!(err.tag(), Some(want_status), "{id}: got {err:?}");
            assert!(expected.get("user_hex").as_opt_str().is_none(), "{id}");
        }
    }

    // Bad recovery byte (0xfe -> v=34) rejects inside recover_address before invoking Secp256k1::recover;
    // every other key invokes the curve once per signature reached in the #115 loop.
    let expected_calls = expected.get("calls").as_u64() as usize;
    let bad_v_stopped = sig_keys.iter().take(expected_calls).any(|&k| k == 0xFE);
    let expected_curve_calls = if bad_v_stopped {
        expected_calls - 1
    } else {
        expected_calls
    };
    assert_eq!(curve.0.get(), expected_curve_calls, "{id}");
}

#[test]
fn replays_all_delay_weight_multisig_emulation_115_vectors() {
    let named_table = named_wire_table();
    let mut suite_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0usize;

    for line in VECTORS_JSONL.lines() {
        if line.is_empty() {
            continue;
        }
        let row = JsonParser::parse(line);
        let case = row.get("case");
        let expected = row.get("expected");
        let suite = case.get("suite").as_str();
        *suite_counts.entry(suite.to_string()).or_default() += 1;
        total += 1;

        match suite {
            "delay_cancel" => check_delay_cancel(case, expected),
            "batch_modify_direct" => check_batch_modify_direct(case, expected),
            "action_weight" | "multisig_weight_direct" => check_action_weight(case, expected),
            "multisig_precheck" => check_multisig_precheck(case, expected, &named_table),
            other => panic!("unexpected suite {other:?}"),
        }
    }

    assert!(total >= 400, "unexpectedly small vector corpus: {total}");
    assert!(suite_counts["delay_cancel"] >= 140);
    assert!(suite_counts["batch_modify_direct"] >= 11);
    assert!(suite_counts["action_weight"] >= 140);
    assert!(suite_counts["multisig_weight_direct"] >= 6);
    assert!(suite_counts["multisig_precheck"] >= 120);
}
