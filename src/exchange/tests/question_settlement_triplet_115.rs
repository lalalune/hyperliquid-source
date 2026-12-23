#![forbid(unsafe_code)]
//! Differential test suite cross-checking EVERY offline-emulated `#115` vector in
//! `research/work-items/RE-008-i3919-question-settlement-triplet-115/vectors.jsonl`
//! against `exchange::question_settlement` across all three triplet copies
//! (`0x55d46f0`, `0x55d5540`, `0x2c5be90`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use exchange::question_settlement::{
    ERR_INCOMPLETE_OUTCOMES, ERR_INVALID_FRACTION, ERR_INVALID_OUTCOME, ERR_MISSING_WINNER,
    ERR_NOT_ZERO_OR_ONE, QUESTION_SETTLEMENT_BUCKET_KEY_OFFSET, QUESTION_SETTLEMENT_BUCKET_STRIDE,
    QUESTION_SETTLEMENT_CALL_SITES, QUESTION_SETTLEMENT_COPY_A_RANGE,
    QUESTION_SETTLEMENT_COPY_B_RANGE, QUESTION_SETTLEMENT_COPY_C_RANGE,
    QUESTION_SETTLEMENT_FDE_SIZE, QUESTION_SETTLEMENT_INDEXMAP_PANIC_LOC,
    QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE, QUESTION_SETTLEMENT_MISSING_QUESTION_TAG,
    QUESTION_SETTLEMENT_OK_TAG, QUESTION_SETTLEMENT_OUT_SIZE,
    QUESTION_SETTLEMENT_QUESTIONS_MAP_OFFSET, QUESTION_SETTLEMENT_REMAINING_OUTCOMES_OFFSET,
    QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES, QUESTION_SETTLEMENT_TEXT_ERR_TAG, QuestionMap,
    QuestionRecord, QuestionSettlementCopy, QuestionSettlementError, SettleOutcomeCall,
    settle_question,
};
use node115_base::l1_map::L1Map;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-008-i3919-question-settlement-triplet-115/vectors.jsonl"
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

    fn as_u16(&self) -> u16 {
        match self {
            Json::Int(n) => u16::try_from(*n).expect("u16 out of range"),
            other => panic!("expected JSON u16, got {other:?}"),
        }
    }

    fn as_u8(&self) -> u8 {
        match self {
            Json::Int(n) => u8::try_from(*n).expect("u8 out of range"),
            other => panic!("expected JSON u8, got {other:?}"),
        }
    }

    fn as_usize(&self) -> usize {
        match self {
            Json::Int(n) => usize::try_from(*n).expect("usize out of range"),
            other => panic!("expected JSON usize, got {other:?}"),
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
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .expect("utf8 hex");
                            let code = u32::from_str_radix(hex, 16).expect("unicode escape");
                            self.pos += 4;
                            out.push(char::from_u32(code).expect("valid scalar"));
                        }
                        other => panic!("unexpected escape \\{}", other as char),
                    }
                }
                other => out.push(other as char),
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
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8 int");
        s.parse::<i128>().expect("valid i128")
    }

    fn parse_value(&mut self) -> Json {
        match self.peek().expect("unexpected EOF") {
            b'"' => Json::Str(self.parse_str()),
            b'{' => {
                self.expect(b'{');
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                loop {
                    let k = self.parse_str();
                    self.expect(b':');
                    let v = self.parse_value();
                    map.insert(k, v);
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
                self.expect(b'[');
                let mut arr = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Json::Arr(arr);
                }
                loop {
                    arr.push(self.parse_value());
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
            b'-' | b'0'..=b'9' => Json::Int(self.parse_int()),
            other => panic!("unexpected JSON byte: {}", other as char),
        }
    }
}

fn parse_json(line: &str) -> Json {
    let mut p = Parser::new(line);
    let val = p.parse_value();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing garbage in JSON line");
    val
}

fn parse_hex_u64(s: &str) -> u64 {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16).expect("valid hex u64")
}

fn parse_hex_112(s: &str) -> [u8; QUESTION_SETTLEMENT_OUT_SIZE] {
    assert_eq!(
        s.len(),
        QUESTION_SETTLEMENT_OUT_SIZE * 2,
        "expected 112-byte hex string"
    );
    let mut out = [0u8; QUESTION_SETTLEMENT_OUT_SIZE];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex byte");
    }
    out
}

fn parse_copy(s: &str) -> QuestionSettlementCopy {
    match s {
        "A" => QuestionSettlementCopy::CopyA,
        "B" => QuestionSettlementCopy::CopyB,
        "C" => QuestionSettlementCopy::CopyC,
        other => panic!("unknown triplet copy {other:?}"),
    }
}

#[test]
fn pinned_triplet_constants_match_115() {
    assert_eq!(QUESTION_SETTLEMENT_COPY_A_RANGE, (0x55d46f0, 0x55d553a));
    assert_eq!(QUESTION_SETTLEMENT_COPY_B_RANGE, (0x55d5540, 0x55d638a));
    assert_eq!(QUESTION_SETTLEMENT_COPY_C_RANGE, (0x2c5be90, 0x2c5ccda));
    for copy in [
        QuestionSettlementCopy::CopyA,
        QuestionSettlementCopy::CopyB,
        QuestionSettlementCopy::CopyC,
    ] {
        let (s, e) = copy.fde_range();
        assert_eq!((e - s) as usize, QUESTION_SETTLEMENT_FDE_SIZE);
        assert_eq!(copy.entry_va(), s);
    }
    assert_eq!(
        QUESTION_SETTLEMENT_SETTLE_OUTCOME_CALLEES,
        [0x55d4420, 0x55d4150, 0x2c5bac0]
    );
    assert_eq!(
        QuestionSettlementCopy::CopyA.settle_outcome_callee(),
        0x55d4420
    );
    assert_eq!(
        QuestionSettlementCopy::CopyB.settle_outcome_callee(),
        0x55d4150
    );
    assert_eq!(
        QuestionSettlementCopy::CopyC.settle_outcome_callee(),
        0x2c5bac0
    );
    assert_eq!(
        QUESTION_SETTLEMENT_CALL_SITES,
        [0x55d3e67, 0x55d1d07, 0x2c5b7d7]
    );
    assert_eq!(QuestionSettlementCopy::CopyA.call_site(), 0x55d3e67);
    assert_eq!(QuestionSettlementCopy::CopyB.call_site(), 0x55d1d07);
    assert_eq!(QuestionSettlementCopy::CopyC.call_site(), 0x2c5b7d7);
    assert_eq!(QUESTION_SETTLEMENT_QUESTIONS_MAP_OFFSET, 0x1b0);
    assert_eq!(QUESTION_SETTLEMENT_BUCKET_STRIDE, 0x78);
    assert_eq!(QUESTION_SETTLEMENT_BUCKET_KEY_OFFSET, 0x70);
    assert_eq!(QUESTION_SETTLEMENT_REMAINING_OUTCOMES_OFFSET, 0x38);
    assert_eq!(QUESTION_SETTLEMENT_OK_TAG, 0x1a2);
    assert_eq!(QUESTION_SETTLEMENT_TEXT_ERR_TAG, 0x191);
    assert_eq!(QUESTION_SETTLEMENT_MISSING_QUESTION_TAG, 0x193);
    assert_eq!(QUESTION_SETTLEMENT_MISSING_QUESTION_SUBCODE, 0x08);
    assert_eq!(QUESTION_SETTLEMENT_OUT_SIZE, 112);
    assert_eq!(
        QUESTION_SETTLEMENT_INDEXMAP_PANIC_LOC,
        (
            "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs",
            762,
            26
        )
    );
    assert_eq!(ERR_INVALID_OUTCOME.len(), 0x23);
    assert_eq!(ERR_INVALID_FRACTION.len(), 0x24);
    assert_eq!(ERR_NOT_ZERO_OR_ONE.len(), 0x33);
    assert_eq!(ERR_MISSING_WINNER.len(), 0x26);
    assert_eq!(ERR_INCOMPLETE_OUTCOMES.len(), 0x37);
}

#[test]
fn differential_all_vectors_against_115_triplet() {
    let lines: Vec<&str> = VECTORS_JSONL
        .lines()
        .filter(|ln| !ln.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        72,
        "expected 72 vectors (24 scenarios x 3 copies)"
    );

    let mut count_a = 0usize;
    let mut count_b = 0usize;
    let mut count_c = 0usize;

    for line in lines {
        let row = parse_json(line);
        let vid = row.field("id").as_str();
        let copy = parse_copy(row.field("copy").as_str());
        match copy {
            QuestionSettlementCopy::CopyA => count_a += 1,
            QuestionSettlementCopy::CopyB => count_b += 1,
            QuestionSettlementCopy::CopyC => count_c += 1,
        }
        assert_eq!(
            parse_hex_u64(row.field("entry_va").as_str()),
            copy.entry_va(),
            "{vid}: entry_va mismatch"
        );
        assert_eq!(
            parse_hex_u64(row.field("settle_callee_va").as_str()),
            copy.settle_outcome_callee(),
            "{vid}: settle_callee_va mismatch"
        );

        let mut questions = QuestionMap::new();
        for q in row.field("questions").as_arr() {
            let qid = q.field("question_id").as_u64();
            let remaining: BTreeSet<u64> = q
                .field("remaining_outcomes")
                .as_arr()
                .iter()
                .map(Json::as_u64)
                .collect();
            questions.insert(
                qid,
                QuestionRecord {
                    remaining_outcomes: remaining,
                },
            );
        }
        assert_eq!(questions.len(), row.field("questions").as_arr().len());

        let question_id = row.field("question_id").as_u64();
        let map_kind = row.field("input_kind").as_str();
        let raw_entries = row.field("entries").as_arr();
        let named_outcome_fractions: L1Map<u64, (f64, String)> = match map_kind {
            "small" => {
                let mut dq = VecDeque::new();
                for e in raw_entries {
                    let oid = e.field("outcome_id").as_u64();
                    let fbits = parse_hex_u64(e.field("fraction_bits").as_str());
                    let desc = e.field("desc").as_str().to_string();
                    dq.push_back((oid, (f64::from_bits(fbits), desc)));
                }
                L1Map::Small(dq)
            }
            "large" => {
                let mut tree = BTreeMap::new();
                for e in raw_entries {
                    let oid = e.field("outcome_id").as_u64();
                    let fbits = parse_hex_u64(e.field("fraction_bits").as_str());
                    let desc = e.field("desc").as_str().to_string();
                    let prev = tree.insert(oid, (f64::from_bits(fbits), desc));
                    assert!(prev.is_none(), "{vid}: duplicate key in large BTreeMap");
                }
                L1Map::Large(tree)
            }
            other => panic!("{vid}: unexpected input_kind {other:?}"),
        };

        let fail_spec = row.field("fail_on_call");
        let fail_on_call: Option<(usize, [u8; QUESTION_SETTLEMENT_OUT_SIZE])> = match fail_spec {
            Json::Null => None,
            Json::Obj(_) => Some((
                fail_spec.field("call_index").as_usize(),
                parse_hex_112(fail_spec.field("raw_hex").as_str()),
            )),
            other => panic!("{vid}: invalid fail_on_call {other:?}"),
        };

        let mut recorded: Vec<SettleOutcomeCall> = Vec::new();
        let result = settle_question(
            &questions,
            question_id,
            named_outcome_fractions,
            |outcome_id, fraction, description| {
                let idx = recorded.len();
                recorded.push(SettleOutcomeCall {
                    outcome_id,
                    fraction,
                    description,
                });
                if let Some((fail_idx, raw)) = fail_on_call {
                    if idx == fail_idx {
                        return Err(raw);
                    }
                }
                Ok(())
            },
        );

        // Verify recorded downstream settle_outcome calls (exact count, order, outcome_id, f64 bits, desc).
        let expected_calls = row.field("expected_settle_calls").as_arr();
        assert_eq!(
            recorded.len(),
            expected_calls.len(),
            "{vid}: settle_outcome call count mismatch"
        );
        for (i, (got, exp)) in recorded.iter().zip(expected_calls.iter()).enumerate() {
            assert_eq!(
                got.outcome_id,
                exp.field("outcome_id").as_u64(),
                "{vid} call {i}: outcome_id mismatch"
            );
            assert_eq!(
                got.fraction.to_bits(),
                parse_hex_u64(exp.field("fraction_bits").as_str()),
                "{vid} call {i}: fraction bits mismatch"
            );
            assert_eq!(
                got.description,
                exp.field("desc").as_str(),
                "{vid} call {i}: desc mismatch"
            );
        }

        // Verify return struct / error variant / tag / subcode / message / raw 112-byte forward.
        let exp_status = row.field("expected_status").as_str();
        let exp_tag = row.field("expected_tag").as_u16();
        match exp_status {
            "ok" => {
                assert_eq!(exp_tag, QUESTION_SETTLEMENT_OK_TAG, "{vid}");
                assert_eq!(result, Ok(()), "{vid}: expected Ok(())");
            }
            "question_not_found" => {
                let err = result.expect_err(&format!("{vid}: expected QuestionNotFound"));
                assert_eq!(err, QuestionSettlementError::QuestionNotFound, "{vid}");
                assert_eq!(err.tag(), exp_tag, "{vid}");
                assert_eq!(
                    err.subcode(),
                    Some(row.field("expected_subcode").as_u8()),
                    "{vid}"
                );
                assert_eq!(err.message(), None, "{vid}");
            }
            "invalid_outcome"
            | "duplicate_winner"
            | "non_binary_fraction"
            | "missing_winner"
            | "incomplete_outcomes" => {
                let expected_err = match exp_status {
                    "invalid_outcome" => QuestionSettlementError::InvalidOutcome,
                    "duplicate_winner" => QuestionSettlementError::DuplicateWinner,
                    "non_binary_fraction" => QuestionSettlementError::NonBinaryFraction,
                    "missing_winner" => QuestionSettlementError::MissingWinner,
                    "incomplete_outcomes" => QuestionSettlementError::IncompleteOutcomes,
                    _ => unreachable!(),
                };
                let err = result.expect_err(&format!("{vid}: expected {expected_err:?}"));
                assert_eq!(err, expected_err, "{vid}");
                assert_eq!(err.tag(), exp_tag, "{vid}");
                assert_eq!(err.subcode(), None, "{vid}");
                assert_eq!(
                    err.message(),
                    Some(row.field("expected_message").as_str()),
                    "{vid}"
                );
            }
            "settle_outcome_failed" => {
                let expected_raw = parse_hex_112(row.field("expected_raw_hex").as_str());
                let err = result.expect_err(&format!("{vid}: expected SettleOutcomeFailed"));
                assert_eq!(
                    err,
                    QuestionSettlementError::SettleOutcomeFailed {
                        tag: exp_tag,
                        raw: expected_raw,
                    },
                    "{vid}"
                );
                assert_eq!(err.tag(), exp_tag, "{vid}");
                assert_eq!(err.subcode(), None, "{vid}");
                assert_eq!(err.message(), None, "{vid}");
            }
            other => panic!("{vid}: unexpected expected_status {other:?}"),
        }
    }

    assert_eq!(count_a, 24, "expected 24 Copy A vectors");
    assert_eq!(count_b, 24, "expected 24 Copy B vectors");
    assert_eq!(count_c, 24, "expected 24 Copy C vectors");
}
