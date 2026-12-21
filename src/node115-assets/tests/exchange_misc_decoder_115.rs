//! Differential tests cross-checking every `#115`-emulated `ExchangeMisc` vector
//! (`research/work-items/RE-004-i3908-exchange-misc-decoder-115/vectors.jsonl`)
//! against the pure-Rust decoder in `node115_assets::exchange_misc`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use node115_assets::exchange_misc::{
    AccountType, Address, BucketGuard, DurationSeconds, ExchangeMisc, ExchangeMiscDecodeError,
    NaiveDateTime115, OraclePx, OracleSource, OracleUpdates, PublisherVisorVersionReport,
    decode_exchange_misc, decode_exchange_misc_detailed,
};

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for vectors.jsonl
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    UInt(u64),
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
            Self::UInt(n) => *n,
            other => panic!("expected JSON u64, got {other:?}"),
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
        let val = p.parse_value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing JSON bytes in {input}");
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

    fn parse_value(&mut self) -> Json {
        self.skip_ws();
        match self.peek() {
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
            b'"' => Json::Str(self.parse_string()),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'0'..=b'9' => Json::UInt(self.parse_u64()),
            other => panic!("unexpected JSON byte {other:#x} at {}", self.pos),
        }
    }

    fn parse_u64(&mut self) -> u64 {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii digits");
        s.parse::<u64>().expect("valid u64")
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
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
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .expect("unicode hex");
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).expect("valid hex");
                            out.push(char::from_u32(code).expect("valid scalar"));
                        }
                        other => panic!("unsupported JSON escape \\{}", other as char),
                    }
                }
                _ => {
                    // Copy full UTF-8 sequence starting at pos - 1.
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.bytes[start..self.pos]).expect("valid utf-8"),
                    );
                }
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_array(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'[');
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse_value());
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                other => panic!("expected ',' or ']', got {other:#x}"),
            }
        }
    }

    fn parse_object(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut out = BTreeMap::new();
        self.skip_ws();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(out);
        }
        loop {
            self.skip_ws();
            let k = self.parse_string();
            self.skip_ws();
            assert_eq!(self.bytes[self.pos], b':');
            self.pos += 1;
            let v = self.parse_value();
            out.insert(k, v);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(out);
                }
                other => panic!("expected ',' or '}}', got {other:#x}"),
            }
        }
    }
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd hex length: {s}");
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for idx in (0..b.len()).step_by(2) {
        let byte = u8::from_str_radix(std::str::from_utf8(&b[idx..idx + 2]).unwrap(), 16).unwrap();
        out.push(byte);
    }
    out
}

fn decode_addr(s: &str) -> Address {
    let raw = decode_hex(s);
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    out
}

fn decode_time_json(v: &Json) -> NaiveDateTime115 {
    let arr = v.as_arr();
    assert_eq!(arr.len(), 3);
    let pdate_hex = arr[0].as_str().strip_prefix("0x").expect("0x packed_date");
    let packed_date = u32::from_str_radix(pdate_hex, 16).expect("u32 packed_date");
    NaiveDateTime115 {
        packed_date,
        secs: arr[1].as_u64() as u32,
        nanos: arr[2].as_u64() as u32,
    }
}

fn expected_ok(obj: &BTreeMap<String, Json>) -> ExchangeMisc {
    let mut uta = BTreeMap::new();
    for entry in obj["uta"].as_arr() {
        let e = entry.as_arr();
        let addr = decode_addr(e[0].as_str());
        let amt = e[1].as_u64();
        let kind = match e[2].as_str() {
            "technical" => AccountType::Technical,
            "treasury" => AccountType::Treasury,
            other => panic!("unexpected AccountType {other}"),
        };
        assert!(uta.insert(addr, (amt, kind)).is_none());
    }

    let mou_obj = obj["mou"].as_obj();
    let u_arr = mou_obj["u"].as_arr();
    assert_eq!(u_arr.len(), 3);
    let mut buckets: [Vec<(u64, OraclePx)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (bi, bucket_json) in u_arr.iter().enumerate() {
        for pair in bucket_json.as_arr() {
            let p = pair.as_arr();
            let asset = p[0].as_u64();
            let px = OraclePx(NonZeroU64::new(p[1].as_u64()).expect("nonzero px"));
            buckets[bi].push((asset, px));
        }
    }
    let source = match mou_obj["l"].as_str() {
        "Oracle" => OracleSource::Oracle,
        "ReferenceOracle" => OracleSource::ReferenceOracle,
        other => panic!("unexpected OracleSource {other}"),
    };
    let mou = OracleUpdates {
        updates: buckets,
        source,
    };

    let sgd = match &obj["sgd_bits"] {
        Json::Null => None,
        Json::Str(hex) => {
            let bits = u64::from_str_radix(hex.strip_prefix("0x").expect("0x sgd_bits"), 16)
                .expect("u64 sgd_bits");
            Some(DurationSeconds::new(f64::from_bits(bits)).expect("valid DurationSeconds"))
        }
        other => panic!("unexpected sgd_bits {other:?}"),
    };

    let sog_arr = obj["sog"].as_arr();
    let sog = BucketGuard {
        last_bucket: sog_arr[0].as_u64(),
        bucket_millis: NonZeroU64::new(sog_arr[1].as_u64()).expect("nonzero bucket_millis"),
    };

    let i = match &obj["i"] {
        Json::Null => None,
        Json::Arr(pair) => Some((pair[0].as_u64(), pair[1].as_bool())),
        other => panic!("unexpected i {other:?}"),
    };

    let mut sre = BTreeSet::new();
    for item in obj["sre"].as_arr() {
        sre.insert(decode_addr(item.as_str()));
    }

    let mut vpv = BTreeMap::new();
    for entry in obj["vpv"].as_arr() {
        let e = entry.as_arr();
        let val = decode_addr(e[0].as_str());
        let version = match &e[1] {
            Json::Null => None,
            Json::Str(s) => Some(decode_addr(s)),
            other => panic!("unexpected vpv version {other:?}"),
        };
        let time = decode_time_json(&e[2]);
        assert!(
            vpv.insert(val, PublisherVisorVersionReport { version, time })
                .is_none()
        );
    }

    ExchangeMisc {
        uta,
        mou,
        sgd,
        sog,
        tde: obj["tde"].as_bool(),
        tce: obj["tce"].as_bool(),
        i,
        mtpt: obj["mtpt"].as_u64(),
        pmc: decode_time_json(&obj["pmc"]),
        sre,
        vpv,
        aci: NonZeroU64::new(obj["aci"].as_u64()).expect("nonzero aci"),
    }
}

fn expected_err(obj: &BTreeMap<String, Json>) -> ExchangeMiscDecodeError {
    match obj["err"].as_str() {
        "InvalidMarkerRead" => ExchangeMiscDecodeError::InvalidMarkerRead,
        "InvalidDataRead" => ExchangeMiscDecodeError::InvalidDataRead,
        "TypeMismatch" => {
            let pair = obj["detail"].as_arr();
            ExchangeMiscDecodeError::TypeMismatch(
                pair[0].as_u64() as u8,
                pair[1].as_u64() as u8,
            )
        }
        "OutOfRange" => ExchangeMiscDecodeError::OutOfRange,
        "LengthMismatch" => ExchangeMiscDecodeError::LengthMismatch(obj["detail"].as_u64() as u32),
        "Syntax" => ExchangeMiscDecodeError::Syntax(obj["detail"].as_str().to_string()),
        "Utf8Error" => ExchangeMiscDecodeError::Utf8Error,
        "DepthLimitExceeded" => ExchangeMiscDecodeError::DepthLimitExceeded,
        other => panic!("unexpected error variant {other}"),
    }
}

fn load_vectors_text() -> String {
    let path = std::env::var("EXCHANGE_MISC_VECTORS_PATH").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-004-i3908-exchange-misc-decoder-115/vectors.jsonl"
        )
        .to_string()
    });
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

#[test]
fn replay_all_node115_emulated_vectors() {
    let text = load_vectors_text();
    let mut count = 0usize;

    for (line_idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = JsonParser::parse(line);
        let obj = parsed.as_obj();
        let name = obj["name"].as_str();
        let depth = obj["depth"].as_u64() as u16;
        let payload = decode_hex(obj["payload_hex"].as_str());
        let want_ok = obj["ok"].as_bool();
        let want_rem = obj["remaining"].as_u64() as usize;

        let (got_res, got_rem) = decode_exchange_misc_detailed(&payload, depth);
        assert_eq!(
            got_rem, want_rem,
            "vector #{line_idx} ({name}): remaining bytes mismatch (got={got_rem}, want={want_rem}, res={got_res:?})"
        );

        if want_ok {
            let got = got_res.unwrap_or_else(|e| {
                panic!("vector #{line_idx} ({name}): expected Ok, got Err({e:?})")
            });
            let want = expected_ok(obj);
            assert_eq!(
                got.sgd.map(DurationSeconds::to_bits),
                want.sgd.map(DurationSeconds::to_bits),
                "vector #{line_idx} ({name}): sgd IEEE-754 bits mismatch"
            );
            assert_eq!(got, want, "vector #{line_idx} ({name}): ExchangeMisc mismatch");
            if depth == 1024 {
                let (got_default, rem_default) =
                    decode_exchange_misc(&payload).expect("default-depth wrapper ok");
                assert_eq!(got_default, want);
                assert_eq!(rem_default, want_rem);
            }
        } else {
            let got_err = got_res.expect_err(&format!(
                "vector #{line_idx} ({name}): expected Err, got Ok"
            ));
            let want_err = expected_err(obj);
            assert_eq!(
                got_err, want_err,
                "vector #{line_idx} ({name}): decode error mismatch"
            );
        }
        count += 1;
    }

    assert!(count >= 100, "expected >= 100 emulated vectors, saw {count}");
}

#[test]
fn sgd_accepts_integer_and_f32_markers_per_0x3423120() {
    // Statically verified from #115 0x3423120 (jump table 0x77b6c8):
    // deserialize_f64 widens f32 (0xca) and all integer markers to f64 before Duration check.
    let mut base_pos_int = Vec::new();
    // FixMap(3): "uta":{}, "mou":{"u":[[],[],[]],"l":"Oracle"}, "sgd":5
    base_pos_int.extend_from_slice(&[
        0x83, 0xa3, b'u', b't', b'a', 0x80, 0xa3, b'm', b'o', b'u', 0x82, 0xa1, b'u', 0x93, 0x90,
        0x90, 0x90, 0xa1, b'l', 0xa6, b'O', b'r', b'a', b'c', b'l', b'e', 0xa3, b's', b'g', b'd',
        0x05,
    ]);
    let (decoded, rem) = decode_exchange_misc(&base_pos_int).expect("pos fixint sgd");
    assert_eq!(rem, 0);
    assert_eq!(decoded.sgd.unwrap().to_bits(), 5.0_f64.to_bits());

    // Negative fixint (-5 = 0xfb) -> Syntax("invalid Duration")
    let mut base_neg_int = base_pos_int.clone();
    *base_neg_int.last_mut().unwrap() = 0xfb;
    let err = decode_exchange_misc(&base_neg_int).expect_err("neg fixint sgd");
    assert_eq!(err, ExchangeMiscDecodeError::Syntax("invalid Duration".into()));

    // f32 (0xca) 2.5_f32 -> 2.5_f64
    let mut base_f32 = base_pos_int[..base_pos_int.len() - 1].to_vec();
    base_f32.push(0xca);
    base_f32.extend_from_slice(&2.5_f32.to_be_bytes());
    let (decoded_f32, rem_f32) = decode_exchange_misc(&base_f32).expect("f32 sgd");
    assert_eq!(rem_f32, 0);
    assert_eq!(decoded_f32.sgd.unwrap().to_bits(), 2.5_f64.to_bits());
}
