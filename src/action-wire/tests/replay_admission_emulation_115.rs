//! Differential cross-check of all offline `#115`-emulated vectors in
//! `research/work-items/RE-010-i3912-replay-admission-emulation-115/vectors.jsonl`
//! against `src/action-wire` (`replay::{ActionWeight, BlockClock, ExpiryUsage,
//! ReplayAdmission, ReplayCounters, ReplayError}` and `nonce_set::NonceRing`).
//!
//! Zero external crates: uses a tiny self-contained JSONL parser.

#![forbid(unsafe_code)]

use action_wire::{
    eip712::ChainSelector,
    error_display::ACTION_SUCCESS_TAG,
    nonce_set::NonceRing,
    replay::{ActionWeight, BlockClock, ExpiryUsage, ReplayAdmission, ReplayCounters, ReplayError},
    ActionContext, Address,
};
use std::collections::BTreeMap;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-010-i3912-replay-admission-emulation-115/vectors.jsonl"
);

// ---------------- Minimal Zero-Dependency JSON Parser ----------------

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
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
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

    fn as_i32(&self) -> i32 {
        match self {
            Json::Int(v) => i32::try_from(*v).expect("i32 out of range"),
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
            _ => self.integer(),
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

    fn integer(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Json::Int(s.parse().unwrap())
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

fn decode_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40);
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn action_weight_from_json(spec: &Json) -> ActionWeight {
    let mut raw = [0u8; 72];
    match spec.get("kind").as_str() {
        "plain" => {
            let idx = spec.get("index").as_u64();
            raw[..8].copy_from_slice(&(0x86 + idx).to_le_bytes());
            ActionWeight::from_record(&raw, None).unwrap()
        }
        "order" => {
            raw[..8].copy_from_slice(&(0x86 + 14u64).to_le_bytes());
            raw[0x18..0x20].copy_from_slice(&spec.get("count").as_u64().to_le_bytes());
            ActionWeight::from_record(&raw, None).unwrap()
        }
        "oracle" => {
            raw[..8].copy_from_slice(&(0x86 + 24u64).to_le_bytes());
            raw[0x20..0x28].copy_from_slice(&spec.get("w20").as_u64().to_le_bytes());
            raw[0x40..0x48].copy_from_slice(&spec.get("w40").as_u64().to_le_bytes());
            ActionWeight::from_record(&raw, None).unwrap()
        }
        "multisig" => {
            let inner = ActionWeight::from_count(spec.get("inner_count").as_u64());
            raw[..8].copy_from_slice(&(0x86 + 52u64).to_le_bytes());
            raw[0x18..0x20].copy_from_slice(&spec.get("sigs").as_u64().to_le_bytes());
            let w = ActionWeight::from_record(&raw, Some(inner)).unwrap();
            assert_eq!(w, inner.multi_sig(spec.get("sigs").as_u64()));
            w
        }
        "hip3_tag2" => {
            raw[..8].copy_from_slice(&(0x86 + 68u64).to_le_bytes());
            raw[8] = 2;
            raw[0x28..0x30].copy_from_slice(&spec.get("w28").as_u64().to_le_bytes());
            ActionWeight::from_record(&raw, None).unwrap()
        }
        other => panic!("unexpected action kind {other:?}"),
    }
}

fn check_vector(row: &Json) -> bool {
    let case = row.get("case");
    let expected = row.get("expected");
    let id = case.get("id").as_str();

    let precheck_tag = case.get("precheck_tag").as_u64() as u16;
    let signer_hex = case.get("signer").as_str();
    let signer = decode_addr(signer_hex);
    let selected_hex = case.get("selected").as_str();

    let clk_j = case.get("clock");
    let clock = BlockClock {
        date: clk_j.get("date").as_i32(),
        seconds: clk_j.get("seconds").as_u64() as u32,
        nanos: clk_j.get("nanos").as_u64() as u32,
    };
    let weight = action_weight_from_json(case.get("action"));

    // Determine whether this #115 vector passes the pre-eligibility gates (precheck == 0x1a2 and
    // usage_map/btree/fallback eligibility) and therefore enters ReplayAdmission::admit.
    let initial_usage_weight_opt = case
        .get("usage_entries")
        .as_arr()
        .iter()
        .find(|u| u.get("addr").as_str() == signer_hex)
        .map(|u| u.get("weight").as_u64());
    let in_usage = initial_usage_weight_opt.is_some();
    let in_btree = case
        .get("btree_keys")
        .as_arr()
        .iter()
        .any(|k| k.as_str() == selected_hex);
    let eligible = in_usage || in_btree || case.get("fallback_eligible").as_bool();

    if precheck_tag != ACTION_SUCCESS_TAG || !eligible {
        // Pre-eligibility rejection: verify counters and usage were untouched in #115.
        assert_eq!(expected.get("outcome").as_str(), "error", "{id}");
        assert_eq!(
            expected.get("after_attempts").as_u64(),
            case.get("attempts").as_u64(),
            "{id}"
        );
        assert_eq!(
            expected.get("after_admitted").as_u64(),
            case.get("admitted").as_u64(),
            "{id}"
        );
        assert!(
            !expected.get("usage_stamped").as_bool(),
            "{id}: pre-eligibility error must not stamp clock"
        );
        assert_eq!(
            expected.get("usage_weight").as_opt_u64(),
            initial_usage_weight_opt,
            "{id}: pre-eligibility error must not alter usage weight"
        );
        let want_tag = if precheck_tag != ACTION_SUCCESS_TAG {
            u64::from(precheck_tag)
        } else {
            0x36
        };
        assert_eq!(expected.get("status_tag").as_u64(), want_tag, "{id}");
        return false;
    }

    // Post-eligibility path: cross-check ReplayAdmission::admit against #115 emulation output!
    let context = ActionContext {
        chain: ChainSelector::Mainnet,
        nonce: case.get("nonce").as_u64(),
        vault_address: None,
        expires_after: case.get("expires_after").as_opt_u64(),
    };
    let initial_ring: Vec<u64> = if case.get("ring_present").as_bool() {
        case.get("ring_nonces")
            .as_arr()
            .iter()
            .map(Json::as_u64)
            .collect()
    } else {
        Vec::new()
    };
    let mut ring = NonceRing::from_deserialized(initial_ring).unwrap();

    let initial_usage_weight = initial_usage_weight_opt.unwrap_or(0);
    let mut usage = ExpiryUsage {
        weight: initial_usage_weight,
        last_charge: None,
    };
    let mut counters = ReplayCounters {
        attempts: case.get("attempts").as_u64(),
        admitted: case.get("admitted").as_u64(),
    };

    let result = ReplayAdmission {
        counters: &mut counters,
        ring: &mut ring,
        signer,
        usage: &mut usage,
    }
    .admit(&context, clock, weight);

    // Counters match identically across all outcomes (including observer panic after dispatch).
    assert_eq!(
        counters.attempts,
        expected.get("after_attempts").as_u64(),
        "{id}: attempts mismatch"
    );
    assert_eq!(
        counters.admitted,
        expected.get("after_admitted").as_u64(),
        "{id}: admitted mismatch"
    );

    // Nonce ring length, head-3, and tail-3 match identically.
    let ring_vec: Vec<u64> = ring.iter().collect();
    assert_eq!(
        ring_vec.len() as u64,
        expected.get("ring_len").as_u64(),
        "{id}: ring_len mismatch"
    );
    let want_head: Vec<u64> = expected
        .get("ring_head3")
        .as_arr()
        .iter()
        .map(Json::as_u64)
        .collect();
    let want_tail: Vec<u64> = expected
        .get("ring_tail3")
        .as_arr()
        .iter()
        .map(Json::as_u64)
        .collect();
    assert_eq!(
        &ring_vec[..ring_vec.len().min(3)],
        want_head.as_slice(),
        "{id}: ring_head3 mismatch"
    );
    assert_eq!(
        &ring_vec[ring_vec.len().saturating_sub(3)..],
        want_tail.as_slice(),
        "{id}: ring_tail3 mismatch"
    );

    // Status tag and usage charge / clock stamp match identically.
    let got_status = result.map_or_else(ReplayError::tag, |()| ACTION_SUCCESS_TAG);
    match expected.get("outcome").as_str() {
        "dispatch" | "observer_unwrap_panic" => {
            assert_eq!(result, Ok(()), "{id}: expected Ok(())");
            assert_eq!(
                usage.weight,
                expected.get("usage_weight").as_u64(),
                "{id}: ordinary usage weight mismatch"
            );
            assert_eq!(
                usage.last_charge,
                Some(clock),
                "{id}: ordinary clock stamp missing"
            );
            assert!(expected.get("usage_stamped").as_bool(), "{id}");
        }
        "error" => {
            let want_tag = expected.get("status_tag").as_u64() as u16;
            assert_eq!(got_status, want_tag, "{id}: error tag mismatch");
            if want_tag == 0xd0 {
                assert_eq!(result, Err(ReplayError::Expired), "{id}");
                assert_eq!(
                    usage.weight,
                    expected.get("usage_weight").as_u64(),
                    "{id}: expired usage weight mismatch"
                );
                assert_eq!(
                    usage.last_charge,
                    Some(clock),
                    "{id}: expired clock stamp missing"
                );
                assert!(expected.get("usage_stamped").as_bool(), "{id}");
            } else {
                assert!(
                    matches!(result, Err(ReplayError::Nonce(_))),
                    "{id}: expected Nonce reject, got {result:?}"
                );
                assert_eq!(usage.last_charge, None, "{id}: nonce error must not stamp");
                assert!(!expected.get("usage_stamped").as_bool(), "{id}");
                if let Some(em_w) = expected.get("usage_weight").as_opt_u64() {
                    assert_eq!(usage.weight, em_w, "{id}: nonce error must not charge");
                }
            }
        }
        other => panic!("{id}: unexpected outcome {other:?}"),
    }

    true
}

#[test]
fn replays_all_replay_admission_emulation_115_vectors() {
    let mut total = 0usize;
    let mut post_elig = 0usize;
    for line in VECTORS_JSONL.lines() {
        if line.is_empty() {
            continue;
        }
        let row = JsonParser::parse(line);
        total += 1;
        if check_vector(&row) {
            post_elig += 1;
        }
    }
    assert_eq!(total, 81, "expected exact 81 emulated vectors");
    assert_eq!(post_elig, 71, "expected exact 71 post-eligibility vectors");
}
