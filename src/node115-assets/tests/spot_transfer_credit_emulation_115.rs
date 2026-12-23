//! Pure-Rust differential test suite for `#115` Spot Token Transfer Credit Execution Body
//! (`0x2c01920..0x2c02dc9`, `5,289 B`, `1,088` insns).
//!
//! Reads every `#115`-emulated vector from
//! `research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/vectors.jsonl`
//! using a zero-dependency JSON parser and asserts bit-for-bit parity against
//! `node115_assets::spot_transfer_credit::execute_spot_transfer_credit`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use node115_assets::qtys::OverflowKind;
use node115_assets::spot_transfer_credit::{
    PendingRateLimiter, RawTime, RecordingSpotCreditOverflowSink, SpotAddress, SpotBalanceRow,
    SpotConversionBook, SpotCreditError, SpotCreditOverflowSite, SpotPairConfig, SpotTokenConfig,
    SpotTransferCreditRequest, SpotTransferCreditState, SpotTransferLedgerEvent, SystemIocSellCall,
    UserRecordRow, execute_spot_transfer_credit,
};

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(i128),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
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

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn parse_val(&mut self) -> Json {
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
            b'"' => Json::Str(self.parse_str()),
            b'[' => {
                self.pos += 1;
                let mut out = Vec::new();
                self.skip_ws();
                if self.peek() == b']' {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                loop {
                    out.push(self.parse_val());
                    self.skip_ws();
                    match self.peek() {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            break;
                        }
                        c => panic!("unexpected byte in array: {}", c as char),
                    }
                }
                Json::Arr(out)
            }
            b'{' => {
                self.pos += 1;
                let mut out = BTreeMap::new();
                self.skip_ws();
                if self.peek() == b'}' {
                    self.pos += 1;
                    return Json::Obj(out);
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_str();
                    self.skip_ws();
                    assert_eq!(self.peek(), b':');
                    self.pos += 1;
                    let v = self.parse_val();
                    out.insert(k, v);
                    self.skip_ws();
                    match self.peek() {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        c => panic!("unexpected byte in object: {}", c as char),
                    }
                }
                Json::Obj(out)
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.peek() == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                Json::Num(s.parse::<i128>().unwrap())
            }
            c => panic!("unexpected json token byte: {}", c as char),
        }
    }

    fn parse_str(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.pos += 1;
        let mut s = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return s,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        _ => panic!("unsupported escape: {}", esc as char),
                    }
                }
                _ => s.push(b as char),
            }
        }
        panic!("unterminated json string");
    }
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            _ => panic!("expected json object, got {self:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            _ => panic!("expected json array, got {self:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            _ => panic!("expected json str, got {self:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            _ => panic!("expected json bool, got {self:?}"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            Json::Num(n) => u64::try_from(*n).unwrap(),
            _ => panic!("expected json u64, got {self:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Json::Num(n) => i64::try_from(*n).unwrap(),
            _ => panic!("expected json i64, got {self:?}"),
        }
    }
    fn as_u32(&self) -> u32 {
        u32::try_from(self.as_u64()).unwrap()
    }
    fn as_u8(&self) -> u8 {
        u8::try_from(self.as_u64()).unwrap()
    }
    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
}

fn parse_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2, "bad hex len: {s}");
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn parse_u64_hex(s: &str) -> u64 {
    let hex = s.strip_prefix("0x").unwrap();
    u64::from_str_radix(hex, 16).unwrap()
}

fn parse_raw_time(v: &Json) -> RawTime {
    let arr = v.as_arr();
    RawTime {
        packed_date: arr[0].as_u32(),
        secs: arr[1].as_u32(),
        nanos: arr[2].as_u32(),
    }
}

fn parse_spot_users(v: &Json) -> BTreeMap<SpotAddress, BTreeMap<u64, SpotBalanceRow>> {
    let mut out = BTreeMap::new();
    for (addr_hex, bal_obj) in v.as_obj() {
        let addr = parse_hex::<20>(addr_hex);
        let mut inner = BTreeMap::new();
        for (tok_s, row_v) in bal_obj.as_obj() {
            let a = row_v.as_arr();
            inner.insert(
                tok_s.parse::<u64>().unwrap(),
                SpotBalanceRow {
                    total: a[0].as_u64(),
                    hold: a[1].as_u64(),
                    entry_ntl: a[2].as_u64(),
                },
            );
        }
        out.insert(addr, inner);
    }
    out
}

fn parse_u64_map(v: &Json) -> BTreeMap<u64, u64> {
    let mut out = BTreeMap::new();
    for (k, val) in v.as_obj() {
        out.insert(k.parse::<u64>().unwrap(), val.as_u64());
    }
    out
}

fn parse_pending(v: &Json) -> BTreeMap<SpotAddress, BTreeMap<u64, u64>> {
    let mut out = BTreeMap::new();
    for (addr_hex, inner_v) in v.as_obj() {
        out.insert(parse_hex::<20>(addr_hex), parse_u64_map(inner_v));
    }
    out
}

fn parse_records(v: &Json) -> BTreeMap<SpotAddress, UserRecordRow> {
    let mut out = BTreeMap::new();
    for (addr_hex, arr_v) in v.as_obj() {
        let a = arr_v.as_arr();
        out.insert(
            parse_hex::<20>(addr_hex),
            UserRecordRow {
                val_a: a[0].as_i64(),
                val_b: a[1].as_i64(),
                mark: a[2].as_bool(),
            },
        );
    }
    out
}

fn parse_state(v: &Json) -> SpotTransferCreditState {
    let o = v.as_obj();
    let rl = o["pending_rate_limiter"].as_obj();
    let mut quote_map = BTreeMap::new();
    for (k, val) in o["quote_token_to_status"].as_obj() {
        quote_map.insert(k.parse::<u64>().unwrap(), val.as_u8());
    }
    SpotTransferCreditState {
        chain_tag: o["chain_tag"].as_u32(),
        round: o["round"].as_u64(),
        height: o["height"].as_u64(),
        nonce: o["nonce"].as_u64(),
        has_nonce: o["has_nonce"].as_bool(),
        time: parse_raw_time(&o["time"]),
        chain_mode: o["chain_mode"].as_u8(),
        native_token: if o["native_token"].is_null() {
            None
        } else {
            Some(o["native_token"].as_u64())
        },
        tokens: o["tokens"]
            .as_arr()
            .iter()
            .map(|t| {
                let to = t.as_obj();
                SpotTokenConfig {
                    name: to["name"].as_str().to_string(),
                    sz_decimals: to["sz_dec"].as_u8(),
                    wei_decimals: to["wei_dec"].as_u8(),
                    spot_pairs: to["spot_pairs"].as_arr().iter().map(Json::as_u64).collect(),
                }
            })
            .collect(),
        spot_pairs: o["spot_pairs"]
            .as_arr()
            .iter()
            .map(|p| {
                let po = p.as_obj();
                SpotPairConfig {
                    base_token: po["base"].as_u64(),
                    quote_token: po["quote"].as_u64(),
                    mid_px: po["mid_px"].as_u64(),
                }
            })
            .collect(),
        fixed_tick_tokens: o["fixed_tick_tokens"]
            .as_arr()
            .iter()
            .map(Json::as_u64)
            .collect(),
        quote_token_to_status: quote_map,
        spot_users: parse_spot_users(&o["spot_users"]),
        burned: parse_u64_map(&o["burned"]),
        pending_balances: parse_pending(&o["pending_balances"]),
        pending_rate_limiter: PendingRateLimiter {
            count: rl["count"].as_u64(),
            last_time: parse_raw_time(&rl["last_time"]),
            period_ms: rl["period_ms"].as_u64(),
            max_count: rl["max_count"].as_u64(),
        },
        records: parse_records(&o["records"]),
    }
}

fn parse_req(v: &Json) -> SpotTransferCreditRequest {
    let o = v.as_obj();
    SpotTransferCreditRequest {
        transfer_kind: o["transfer_kind"].as_u32(),
        route_mode: o["route_mode"].as_u8(),
        activation_fee_usdc_ntl: o["activation_fee_usdc_ntl"].as_u64(),
        mark_record_flag: o["mark_record_flag"].as_bool(),
        token: o["token"].as_u64(),
        amount_wei: o["amount_wei"].as_u64(),
        mark_px: o["mark_px"].as_u64(),
        entry_px: o["entry_px"].as_u64(),
        notional_delta: o["notional_delta"].as_i64(),
        destination: parse_hex::<20>(o["destination"].as_str()),
    }
}

struct MockIocBook {
    sold_token_wei: u64,
    received_usdc_wei: u64,
    err_msg: Option<String>,
}

impl SpotConversionBook for MockIocBook {
    fn execute_system_ioc_sell(
        &mut self,
        _call: SystemIocSellCall,
        token: u64,
        system_balances: &mut BTreeMap<u64, SpotBalanceRow>,
    ) -> Result<(), String> {
        let row = system_balances.entry(token).or_default();
        row.total = row.total.saturating_sub(self.sold_token_wei);
        if self.received_usdc_wei != 0 {
            let u0 = system_balances.entry(0).or_default();
            u0.total = u0.total.saturating_add(self.received_usdc_wei);
        }
        match &self.err_msg {
            Some(msg) => Err(msg.clone()),
            None => Ok(()),
        }
    }
}

fn parse_overflow_list(v: &Json) -> Vec<(SpotCreditOverflowSite, OverflowKind)> {
    v.as_arr()
        .iter()
        .map(|item| {
            let a = item.as_arr();
            let site = match a[0].as_str() {
                "WeiAdd" => SpotCreditOverflowSite::WeiAdd,
                "HoldSub" => SpotCreditOverflowSite::HoldSub,
                "RecordAccrualAdd" => SpotCreditOverflowSite::RecordAccrualAdd,
                other => panic!("unknown overflow site: {other}"),
            };
            let kind = match a[1].as_str() {
                "UnsignedAdd" => OverflowKind::UnsignedAdd,
                "UnsignedSub" => OverflowKind::UnsignedSub,
                "SignedAdd" => OverflowKind::SignedAdd,
                "SignedSub" => OverflowKind::SignedSub,
                "UnsignedMul" => OverflowKind::UnsignedMul,
                other => panic!("unknown overflow kind: {other}"),
            };
            (site, kind)
        })
        .collect()
}

fn parse_ledger_events(v: &Json) -> Vec<SpotTransferLedgerEvent> {
    v.as_arr()
        .iter()
        .map(|ev| {
            let o = ev.as_obj();
            match o["kind"].as_str() {
                "SpotTransferSurplus" => {
                    let us = o["users"].as_arr();
                    SpotTransferLedgerEvent::SpotTransferSurplus {
                        users: [
                            parse_hex::<20>(us[0].as_str()),
                            parse_hex::<20>(us[1].as_str()),
                        ],
                        time: parse_raw_time(&o["time"]),
                        tx_hash: parse_hex::<32>(o["tx_hash"].as_str()),
                        nonce: o["nonce"].as_u64(),
                        token_name: o["token_name"].as_str().to_string(),
                        amount_bits: parse_u64_hex(o["amount_bits"].as_str()),
                        usdc_value_bits: parse_u64_hex(o["usdc_value_bits"].as_str()),
                    }
                }
                "AccountActivationGas" => SpotTransferLedgerEvent::AccountActivationGas {
                    user: parse_hex::<20>(o["user"].as_str()),
                    time: parse_raw_time(&o["time"]),
                    tx_hash: parse_hex::<32>(o["tx_hash"].as_str()),
                    token_name: o["token_name"].as_str().to_string(),
                    amount_bits: parse_u64_hex(o["amount_bits"].as_str()),
                },
                other => panic!("unknown ledger event kind: {other}"),
            }
        })
        .collect()
}

fn parse_expected_error(name: &str) -> Option<SpotCreditError> {
    match name {
        "OptionUnwrapSpotMeta119" => Some(SpotCreditError::OptionUnwrapSpotMeta119),
        "BoundsCheckSpotMeta590" => Some(SpotCreditError::BoundsCheckSpotMeta590),
        "ResultUnwrapQtys847" => Some(SpotCreditError::ResultUnwrapQtys847),
        "OptionUnwrapSpotMeta1206" => Some(SpotCreditError::OptionUnwrapSpotMeta1206),
        "OptionUnwrapSpotMeta1074" => Some(SpotCreditError::OptionUnwrapSpotMeta1074),
        "SubOverflowSpotMeta1055" => Some(SpotCreditError::SubOverflowSpotMeta1055),
        "DebitUnderflow" => Some(SpotCreditError::DebitUnderflow),
        "AllocError" => None,
        other => panic!("unexpected diverge error tag: {other}"),
    }
}

#[test]
fn spot_transfer_credit_matches_all_node115_emulated_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vectors_path = manifest_dir
        .join("../..")
        .join("research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/vectors.jsonl");
    let content = fs::read_to_string(&vectors_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", vectors_path.display()));
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(!lines.is_empty(), "vectors.jsonl must not be empty");

    let mut checked_ok = 0usize;
    let mut checked_diverge = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let row = Parser::new(line).parse_val();
        let ro = row.as_obj();
        let case = ro["case"].as_obj();
        let exp = ro["expected"].as_obj();
        let id = case["id"].as_str();

        let mut state = parse_state(&case["state"]);
        let req = parse_req(&case["request"]);
        let mut book = match case.get("ioc_sell") {
            Some(iv) if !iv.is_null() => {
                let io = iv.as_obj();
                MockIocBook {
                    sold_token_wei: io["sold_token_wei"].as_u64(),
                    received_usdc_wei: io["received_usdc_wei"].as_u64(),
                    err_msg: if io["err_msg"].is_null() {
                        None
                    } else {
                        Some(io["err_msg"].as_str().to_string())
                    },
                }
            }
            _ => MockIocBook {
                sold_token_wei: 0,
                received_usdc_wei: 0,
                err_msg: None,
            },
        };
        let mut sink = RecordingSpotCreditOverflowSink::default();

        let status = exp["status"].as_str();
        if status == "diverge" {
            let err_name = exp["error"].as_str();
            if let Some(want_err) = parse_expected_error(err_name) {
                let got = execute_spot_transfer_credit(&mut state, &req, &mut book, &mut sink);
                assert_eq!(got, Err(want_err), "vector #{idx} ({id}) error mismatch");
                assert_eq!(
                    sink.events,
                    parse_overflow_list(&exp["overflow_reports"]),
                    "vector #{idx} ({id}) diverge overflow reports mismatch"
                );
            } else {
                // Synthetic OOM (`AllocError`) is an allocator-failure emulation probe.
                let got = execute_spot_transfer_credit(&mut state, &req, &mut book, &mut sink);
                assert!(
                    got.is_ok(),
                    "vector #{idx} ({id}) OOM probe should succeed without OOM in Rust"
                );
            }
            checked_diverge += 1;
            continue;
        }

        assert_eq!(status, "ok", "unexpected status on vector #{idx} ({id})");
        let got = execute_spot_transfer_credit(&mut state, &req, &mut book, &mut sink)
            .unwrap_or_else(|e| panic!("vector #{idx} ({id}) unexpectedly errored: {e:?}"));

        assert_eq!(
            got.fee_f64_bits,
            parse_u64_hex(exp["fee_f64_bits"].as_str()),
            "vector #{idx} ({id}) fee_f64_bits mismatch"
        );
        assert_eq!(
            got.final_recipient,
            parse_hex::<20>(exp["final_recipient"].as_str()),
            "vector #{idx} ({id}) final_recipient mismatch"
        );
        assert_eq!(
            state.spot_users,
            parse_spot_users(&exp["spot_users"]),
            "vector #{idx} ({id}) spot_users mismatch"
        );
        assert_eq!(
            state.burned,
            parse_u64_map(&exp["burned"]),
            "vector #{idx} ({id}) burned mismatch"
        );
        assert_eq!(
            state.pending_balances,
            parse_pending(&exp["pending_balances"]),
            "vector #{idx} ({id}) pending_balances mismatch"
        );
        let rl_exp = exp["pending_rate_limiter"].as_obj();
        assert_eq!(
            state.pending_rate_limiter.count,
            rl_exp["count"].as_u64(),
            "vector #{idx} ({id}) rate_limiter.count mismatch"
        );
        assert_eq!(
            state.pending_rate_limiter.last_time,
            parse_raw_time(&rl_exp["last_time"]),
            "vector #{idx} ({id}) rate_limiter.last_time mismatch"
        );
        assert_eq!(
            state.records,
            parse_records(&exp["records"]),
            "vector #{idx} ({id}) records mismatch"
        );
        let want_ioc = if exp["ioc_sell_call"].is_null() {
            None
        } else {
            let ic = exp["ioc_sell_call"].as_obj();
            Some(SystemIocSellCall {
                spot_idx: ic["spot_idx"].as_u64(),
                limit_px: ic["limit_px"].as_u64(),
                order_sz: ic["order_sz"].as_u64(),
                tx_hash: parse_hex::<32>(ic["tx_hash"].as_str()),
            })
        };
        assert_eq!(
            got.ioc_sell_call, want_ioc,
            "vector #{idx} ({id}) ioc_sell_call mismatch"
        );
        assert_eq!(
            got.ledger_events,
            parse_ledger_events(&exp["ledger_events"]),
            "vector #{idx} ({id}) ledger_events mismatch"
        );
        assert_eq!(
            sink.events,
            parse_overflow_list(&exp["overflow_reports"]),
            "vector #{idx} ({id}) overflow_reports mismatch"
        );
        checked_ok += 1;
    }

    assert_eq!(lines.len(), 49, "expected 49 vectors in vectors.jsonl");
    assert_eq!(checked_ok, 46, "expected 46 ok vectors, got {checked_ok}");
    assert_eq!(
        checked_diverge, 3,
        "expected 3 diverge vectors, got {checked_diverge}"
    );
}
