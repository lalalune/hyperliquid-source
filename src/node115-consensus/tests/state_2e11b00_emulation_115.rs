#![forbid(unsafe_code)]
//! Differential tests binding `node115_consensus::expensive_status` against every
//! `#115` offline x86-64 emulation vector in
//! `research/work-items/RE-008-i3926-state-2e11b00-emulation-115/vectors.jsonl`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use node115_consensus::expensive_status::{
    DISCONNECTED_HOME_ALERT_PREFIX, DISCONNECTED_ROUND_GAP, EXECUTION_FINAL_OFFSET,
    EXPENSIVE_STATUS_METRIC_ID, ExpensiveStatusError, ExpensiveStatusProvider,
    ExpensiveStatusSnapshot, ExpensiveStatusState, HorizonStatus, NEXT_PROPOSERS_WINDOW,
    NonLocalChainSite, RotationPlan, StatusLinerState, StatusTimestamp, VALIDATOR_SET_FINAL_OFFSET,
    compute_final_until, compute_horizon_margin, is_pair_disconnected, monotonic_elapsed_secs,
    write_expensive_status,
};
use node115_consensus::round_progression::Address;

const EXPECTED_VECTOR_COUNT: usize = 26;

#[derive(Clone, Debug, PartialEq)]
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
            other => panic!("expected JSON u64, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Int(n) => i64::try_from(*n).expect("i64 range"),
            other => panic!("expected JSON i64, got {other:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        u32::try_from(self.as_u64()).expect("u32 range")
    }

    fn as_u8(&self) -> u8 {
        u8::try_from(self.as_u64()).expect("u8 range")
    }

    fn get(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn eat(&mut self, expected: u8) {
        assert_eq!(self.peek(), Some(expected), "at byte {}", self.pos);
        self.pos += 1;
    }

    fn parse_value(&mut self) -> Json {
        self.skip_ws();
        match self.peek().expect("unexpected EOF") {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            ch => panic!("unexpected byte {ch} at {}", self.pos),
        }
    }

    fn parse_str(&mut self) -> String {
        self.eat(b'"');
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
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                        let code = u32::from_str_radix(hex, 16).unwrap();
                        self.pos += 4;
                        out.push(char::from_u32(code).unwrap());
                    }
                    other => panic!("unsupported escape \\{other}"),
                }
            } else {
                out.push(char::from(b));
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_num(&mut self) -> Json {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if is_float {
            Json::Float(slice.parse::<f64>().unwrap())
        } else {
            Json::Int(slice.parse::<i128>().unwrap())
        }
    }

    fn parse_arr(&mut self) -> Json {
        self.eat(b'[');
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse_value());
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Json::Arr(out);
                }
                other => panic!("expected ',' or ']' in array, got {other:?}"),
            }
        }
    }

    fn parse_obj(&mut self) -> Json {
        self.eat(b'{');
        let mut out = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Json::Obj(out);
        }
        loop {
            self.skip_ws();
            let key = self.parse_str();
            self.skip_ws();
            self.eat(b':');
            let val = self.parse_value();
            out.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Json::Obj(out);
                }
                other => panic!("expected ',' or '}}' in object, got {other:?}"),
            }
        }
    }
}

fn parse_json(line: &str) -> Json {
    let mut p = Parser::new(line);
    let val = p.parse_value();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
    val
}

fn decode_addr(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "address hex must be 40 chars: {hex}");
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn decode_ts(v: &Json) -> StatusTimestamp {
    let arr = v.as_arr();
    assert_eq!(arr.len(), 2);
    StatusTimestamp {
        secs: arr[0].as_i64(),
        nanos: arr[1].as_u32(),
    }
}

type NestedRoundMap = BTreeMap<Address, BTreeMap<Address, u64>>;

#[derive(Clone, Debug, Eq, PartialEq)]
struct HomeAlertCall {
    round: u64,
    affected: BTreeSet<Address>,
    home_disconnected: NestedRoundMap,
}

fn decode_nested_map(v: &Json) -> NestedRoundMap {
    let mut out = BTreeMap::new();
    for (dk, inner) in v.as_obj() {
        let mut inner_map = BTreeMap::new();
        for (sk, round) in inner.as_obj() {
            inner_map.insert(decode_addr(sk), round.as_u64());
        }
        out.insert(decode_addr(dk), inner_map);
    }
    out
}

fn decode_addr_set(v: &Json) -> BTreeSet<Address> {
    v.as_arr().iter().map(|e| decode_addr(e.as_str())).collect()
}

struct MockProvider {
    monotonic_seq: Vec<StatusTimestamp>,
    monotonic_calls: usize,
    wall_seq: Vec<StatusTimestamp>,
    wall_calls: usize,
    jailed_result: Result<BTreeSet<Address>, u8>,
    jailed_query_round: Option<u64>,
    validators_result: Result<BTreeSet<Address>, u8>,
    validators_query_round: Option<u64>,
    static_config_uninit: bool,
    static_config_forced: usize,
    home_alert: Option<HomeAlertCall>,
    proposer_results: Vec<Result<Address, u8>>,
    proposer_queries: Vec<(u64, u64)>,
    low_hb_count: usize,
    low_hb_called: bool,
    low_hb_validators: Option<BTreeSet<Address>>,
    stakes_result: Result<u64, u8>,
    stakes_query_round: Option<u64>,
    heartbeat_statuses_handle: u64,
    heartbeat_statuses_now: Option<StatusTimestamp>,
    rotation: Option<RotationPlan>,
    rotation_checked: bool,
    rotation_args: Option<(StatusLinerState, StatusTimestamp)>,
    opened_writer_path: Option<String>,
    written_time: Option<StatusTimestamp>,
    written_snapshot: Option<ExpensiveStatusSnapshot>,
    global_extra_flush: bool,
    flush_returns_err: bool,
    flushed: bool,
    metric: Option<(u8, f64)>,
}

impl ExpensiveStatusProvider for MockProvider {
    fn monotonic_now(&mut self) -> StatusTimestamp {
        let ts = self.monotonic_seq[self.monotonic_calls];
        self.monotonic_calls += 1;
        ts
    }

    fn jailed_validators(&mut self, lookup_round: u64) -> Result<BTreeSet<Address>, u8> {
        self.jailed_query_round = Some(lookup_round);
        self.jailed_result.clone()
    }

    fn active_validators(&mut self, lookup_round: u64) -> Result<BTreeSet<Address>, u8> {
        self.validators_query_round = Some(lookup_round);
        self.validators_result.clone()
    }

    fn force_static_config(&mut self) {
        if self.static_config_uninit {
            self.static_config_uninit = false;
            self.static_config_forced += 1;
        }
    }

    fn log_home_disconnected(
        &mut self,
        round: u64,
        affected: &BTreeSet<Address>,
        home_disconnected: &BTreeMap<Address, BTreeMap<Address, u64>>,
    ) {
        self.home_alert = Some(HomeAlertCall {
            round,
            affected: affected.clone(),
            home_disconnected: home_disconnected.clone(),
        });
    }

    fn proposer_for_round(&mut self, round: u64, schedule_round: u64) -> Result<Address, u8> {
        let idx = self.proposer_queries.len();
        self.proposer_queries.push((round, schedule_round));
        self.proposer_results.get(idx).copied().unwrap_or(Err(5))
    }

    fn low_heartbeat_count(&mut self, active_validators: &BTreeSet<Address>) -> usize {
        self.low_hb_called = true;
        self.low_hb_validators = Some(active_validators.clone());
        self.low_hb_count
    }

    fn current_stakes(&mut self, lookup_round: u64) -> Result<u64, u8> {
        self.stakes_query_round = Some(lookup_round);
        self.stakes_result
    }

    fn wall_time_now(&mut self) -> StatusTimestamp {
        let ts = self.wall_seq[self.wall_calls];
        self.wall_calls += 1;
        ts
    }

    fn collect_heartbeat_statuses(&mut self, now: StatusTimestamp) -> u64 {
        self.heartbeat_statuses_now = Some(now);
        self.heartbeat_statuses_handle
    }

    fn liner_rotation(
        &mut self,
        liner: &StatusLinerState,
        now: StatusTimestamp,
    ) -> Option<RotationPlan> {
        self.rotation_checked = true;
        self.rotation_args = Some((*liner, now));
        self.rotation.clone()
    }

    fn liner_open_writer(&mut self, path: &str) {
        self.opened_writer_path = Some(path.to_owned());
    }

    fn liner_write_status(&mut self, now: StatusTimestamp, snapshot: &ExpensiveStatusSnapshot) {
        self.written_time = Some(now);
        self.written_snapshot = Some(snapshot.clone());
    }

    fn global_extra_flush_enabled(&self) -> bool {
        self.global_extra_flush
    }

    fn liner_flush(&mut self) -> Result<(), u64> {
        self.flushed = true;
        if self.flush_returns_err {
            Err(0xDEAD_0001)
        } else {
            Ok(())
        }
    }

    fn record_metric(&mut self, metric_id: u8, elapsed_secs: f64) {
        self.metric = Some((metric_id, elapsed_secs));
    }
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-008-i3926-state-2e11b00-emulation-115/vectors.jsonl")
}

#[test]
fn all_26_emulation_vectors_match_node115_state_2e11b00() {
    let raw = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), EXPECTED_VECTOR_COUNT);

    for line in &lines {
        let row = parse_json(line);
        let vid = row.get("id").as_str();
        let inp = row.get("input");
        let exp = row.get("expected");
        let exp_trace = exp.get("trace");

        let liner_in = inp.get("liner");
        let mut state = ExpensiveStatusState {
            home_validator: decode_addr(inp.get("home_validator").as_str()),
            chain_byte: inp.get("chain_byte").as_u8(),
            round: inp.get("round").as_u64(),
            last_commit_round: inp.get("last_commit_round").as_u64(),
            high_qc_round: inp.get("high_qc_round").as_u64(),
            schedule_round: inp.get("schedule_round").as_u64(),
            validator_set_round: inp.get("validator_set_round").as_u64(),
            execution_round: inp.get("execution_round").as_u64(),
            n_queries_beyond_horizon: inp.get("n_queries_beyond_horizon").as_u64(),
            peer_last_rounds: decode_nested_map(inp.get("peer_last_rounds")),
            liner: StatusLinerState {
                stream_open: liner_in.get("stream_open").as_bool(),
                date: liner_in.get("date").as_u32(),
                last_time: decode_ts(liner_in.get("last_time")),
                hour: match liner_in.get("hour") {
                    Json::Null => None,
                    other => Some(other.as_u8()),
                },
                extra_flush: liner_in.get("extra_flush").as_bool(),
            },
        };

        let jailed_res = match inp.get("jailed_result").as_obj().get("ok") {
            Some(v) => Ok(decode_addr_set(v)),
            None => Err(inp.get("jailed_result").get("err").get("tag").as_u8()),
        };
        let validators_res = match inp.get("validators_result").as_obj().get("ok") {
            Some(v) => Ok(decode_addr_set(v)),
            None => Err(inp.get("validators_result").get("err").get("tag").as_u8()),
        };
        let stakes_res = match inp.get("stakes_result").as_obj().get("ok") {
            Some(v) => Ok(v.as_u64()),
            None => Err(inp.get("stakes_result").get("err").get("tag").as_u8()),
        };
        let proposer_results = inp
            .get("proposer_results")
            .as_arr()
            .iter()
            .map(|entry| match entry {
                Json::Str(s) => Ok(decode_addr(s)),
                Json::Obj(m) => Err(m.get("err").unwrap().get("tag").as_u8()),
                _ => Err(5),
            })
            .collect();
        let rotation = match inp.get("rotation") {
            Json::Null => None,
            r => Some(RotationPlan {
                date: r.get("date").as_u32(),
                hour: match r.get("hour") {
                    Json::Null => None,
                    h => Some(h.as_u8()),
                },
                path: r.get("path").as_str().to_owned(),
            }),
        };

        let initial_liner = state.liner;
        let expected_active_validators = validators_res.as_ref().ok().cloned();
        let expected_jailed = jailed_res.as_ref().ok().cloned();
        let expected_stakes = stakes_res.ok();
        let wall_seq: Vec<StatusTimestamp> = inp
            .get("wall_times")
            .as_arr()
            .iter()
            .map(decode_ts)
            .collect();

        let mut provider = MockProvider {
            monotonic_seq: inp
                .get("monotonic_times")
                .as_arr()
                .iter()
                .map(decode_ts)
                .collect(),
            monotonic_calls: 0,
            wall_seq: wall_seq.clone(),
            wall_calls: 0,
            jailed_result: jailed_res,
            jailed_query_round: None,
            validators_result: validators_res,
            validators_query_round: None,
            static_config_uninit: inp.get("static_cfg_uninit").as_bool(),
            static_config_forced: 0,
            home_alert: None,
            proposer_results,
            proposer_queries: Vec::new(),
            low_hb_count: inp.get("low_hb_count").as_u64() as usize,
            low_hb_called: false,
            low_hb_validators: None,
            stakes_result: stakes_res,
            stakes_query_round: None,
            heartbeat_statuses_handle: inp.get("heartbeat_statuses_handle").as_u64(),
            heartbeat_statuses_now: None,
            rotation,
            rotation_checked: false,
            rotation_args: None,
            opened_writer_path: None,
            written_time: None,
            written_snapshot: None,
            global_extra_flush: inp.get("global_extra_flush").as_bool(),
            flush_returns_err: inp.get("flush_returns_err").as_bool(),
            flushed: false,
            metric: None,
        };

        let res = write_expensive_status(&mut state, &mut provider);

        // 1. Outcome match (Ok, Err from validators, or Local chain unimplemented panic).
        let exp_outcome = exp.get("outcome");
        match exp_outcome.get("kind").as_str() {
            "ok" => {
                let report = res.unwrap_or_else(|e| panic!("{vid}: expected Ok, got Err({e:?})"));
                assert_eq!(
                    report.snapshot.next_proposers.len(),
                    NEXT_PROPOSERS_WINDOW,
                    "{vid}"
                );
                assert_eq!(
                    report.rotated_liner,
                    provider.opened_writer_path.is_some(),
                    "{vid}: rotated_liner"
                );
                assert_eq!(
                    report.flushed_liner, provider.flushed,
                    "{vid}: flushed_liner"
                );
                assert_eq!(
                    report.logged_home_alert,
                    provider.home_alert.is_some(),
                    "{vid}: logged_home_alert"
                );
                match &provider.home_alert {
                    Some(ha) => {
                        assert_eq!(report.affected_validators, ha.affected, "{vid}");
                        assert_eq!(
                            report.home_disconnected_validators, ha.home_disconnected,
                            "{vid}"
                        );
                    }
                    None => {
                        assert!(report.home_disconnected_validators.is_empty(), "{vid}");
                    }
                }

                // Exact metric bit-equality!
                let exp_metric = exp_trace.get("metric");
                let (got_mid, got_elapsed) = provider.metric.expect("metric recorded");
                assert_eq!(got_mid, exp_metric.get("id").as_u8(), "{vid}: metric id");
                assert_eq!(got_mid, EXPENSIVE_STATUS_METRIC_ID, "{vid}: metric const");
                assert_eq!(
                    format!("{:016x}", got_elapsed.to_bits()),
                    exp_metric.get("elapsed_bits").as_str(),
                    "{vid}: metric elapsed f64 bits"
                );
                assert_eq!(
                    report.elapsed_secs.to_bits(),
                    got_elapsed.to_bits(),
                    "{vid}"
                );

                // Check written snapshot when stream_open == true, and report.snapshot when closed.
                match exp_trace.get("written_snapshot") {
                    Json::Null => {
                        assert!(!report.wrote_liner, "{vid}");
                        assert!(provider.written_snapshot.is_none(), "{vid}");
                        assert!(provider.written_time.is_none(), "{vid}");
                        let expected_final =
                            compute_final_until(state.validator_set_round, state.execution_round);
                        assert_eq!(
                            report.snapshot.home_validator, state.home_validator,
                            "{vid}"
                        );
                        assert_eq!(report.snapshot.round, state.round, "{vid}");
                        assert_eq!(
                            report.snapshot.last_commit_round, state.last_commit_round,
                            "{vid}"
                        );
                        assert_eq!(report.snapshot.qc_round, state.high_qc_round, "{vid}");
                        assert_eq!(
                            report.snapshot.execution_round, state.execution_round,
                            "{vid}"
                        );
                        assert_eq!(report.snapshot.final_until, expected_final, "{vid}");
                        assert_eq!(
                            report.snapshot.horizon_status,
                            HorizonStatus {
                                horizon_margin: compute_horizon_margin(
                                    expected_final,
                                    state.schedule_round,
                                ),
                                n_queries_beyond_horizon: state.n_queries_beyond_horizon,
                            },
                            "{vid}"
                        );
                        assert_eq!(
                            report.snapshot.current_stakes_handle, expected_stakes,
                            "{vid}"
                        );
                        assert_eq!(
                            report.snapshot.current_jailed_validators, expected_jailed,
                            "{vid}"
                        );
                        assert_eq!(
                            report.snapshot.heartbeat_statuses_handle,
                            provider.heartbeat_statuses_handle,
                            "{vid}"
                        );
                    }
                    ws => {
                        assert!(report.wrote_liner, "{vid}");
                        let got_snap = provider
                            .written_snapshot
                            .as_ref()
                            .expect("written snapshot");
                        assert_eq!(got_snap, &report.snapshot, "{vid}");
                        assert_eq!(
                            got_snap.home_validator,
                            decode_addr(ws.get("home_validator").as_str()),
                            "{vid}"
                        );
                        assert_eq!(got_snap.round, ws.get("round").as_u64(), "{vid}");
                        assert_eq!(
                            got_snap.last_commit_round,
                            ws.get("last_commit_round").as_u64(),
                            "{vid}"
                        );
                        assert_eq!(got_snap.qc_round, ws.get("qc_round").as_u64(), "{vid}");
                        assert_eq!(
                            got_snap.execution_round,
                            ws.get("execution_round").as_u64(),
                            "{vid}"
                        );
                        assert_eq!(
                            got_snap.final_until,
                            ws.get("final_until").as_u64(),
                            "{vid}"
                        );
                        assert_eq!(
                            got_snap.horizon_status,
                            HorizonStatus {
                                horizon_margin: ws.get("horizon_margin").as_i64(),
                                n_queries_beyond_horizon: ws
                                    .get("n_queries_beyond_horizon")
                                    .as_u64(),
                            },
                            "{vid}"
                        );
                        let exp_stakes = match ws.get("current_stakes_handle") {
                            Json::Null => None,
                            h => Some(h.as_u64()),
                        };
                        assert_eq!(got_snap.current_stakes_handle, exp_stakes, "{vid}");
                        let exp_jailed = match ws.get("current_jailed_validators") {
                            Json::Null => None,
                            arr => Some(decode_addr_set(arr)),
                        };
                        assert_eq!(got_snap.current_jailed_validators, exp_jailed, "{vid}");
                        let exp_np: Vec<Option<Address>> = ws
                            .get("next_proposers")
                            .as_arr()
                            .iter()
                            .map(|e| match e {
                                Json::Null => None,
                                Json::Str(s) => Some(decode_addr(s)),
                                other => panic!("{vid}: bad next_proposer {other:?}"),
                            })
                            .collect();
                        assert_eq!(got_snap.next_proposers, exp_np, "{vid}");
                        assert_eq!(
                            got_snap.validators_missing_heartbeat,
                            decode_addr_set(ws.get("validators_missing_heartbeat")),
                            "{vid}"
                        );
                        assert_eq!(
                            got_snap.disconnected_validators,
                            decode_nested_map(ws.get("disconnected_validators")),
                            "{vid}"
                        );
                        assert_eq!(
                            got_snap.heartbeat_statuses_handle,
                            ws.get("heartbeat_statuses_handle").as_u64(),
                            "{vid}"
                        );
                        assert_eq!(
                            provider.written_time,
                            Some(decode_ts(exp_trace.get("written_time"))),
                            "{vid}"
                        );
                    }
                }
            }
            "err" => {
                let exp_tag = exp_outcome.get("err").get("tag").as_u8();
                assert_eq!(
                    res,
                    Err(ExpensiveStatusError::ValidatorsLookupFailed { tag: exp_tag }),
                    "{vid}"
                );
                assert!(
                    provider.metric.is_none(),
                    "{vid}: metric must not run on validators Err"
                );
            }
            "panic" => {
                assert_eq!(
                    exp_outcome.get("loc_va").as_str(),
                    "0x6411208",
                    "{vid}: aws_name.rs:213"
                );
                assert_eq!(exp_outcome.get("msg").as_str(), "not implemented", "{vid}");
                let exp_site = if exp_trace.get("low_heartbeat_called").as_bool() {
                    NonLocalChainSite::LowHeartbeat
                } else {
                    NonLocalChainSite::DisconnectedPairs
                };
                assert_eq!(
                    res,
                    Err(ExpensiveStatusError::LocalChainUnimplemented { site: exp_site }),
                    "{vid}"
                );
            }
            other => panic!("{vid}: unexpected outcome kind {other}"),
        }

        // 2. Post-call mutated state matches ELF memory bit-for-bit!
        assert_eq!(
            state.peer_last_rounds,
            decode_nested_map(exp.get("final_peer_last_rounds")),
            "{vid}: peer_last_rounds mutation mismatch"
        );
        let fl = exp.get("final_liner");
        assert_eq!(
            state.liner,
            StatusLinerState {
                stream_open: fl.get("stream_open").as_bool(),
                date: fl.get("date").as_u32(),
                last_time: decode_ts(fl.get("last_time")),
                hour: match fl.get("hour") {
                    Json::Null => None,
                    h => Some(h.as_u8()),
                },
                extra_flush: fl.get("extra_flush").as_bool(),
            },
            "{vid}: final_liner mismatch"
        );

        // 3. Every provider/callback call count and argument matches ELF trace!
        assert_eq!(
            provider.monotonic_calls as u64,
            exp_trace.get("monotonic_calls").as_u64(),
            "{vid}"
        );
        assert_eq!(
            provider.wall_calls as u64,
            exp_trace.get("wall_time_calls").as_u64(),
            "{vid}"
        );
        assert_eq!(
            provider.jailed_query_round,
            match exp_trace.get("jailed_query_round") {
                Json::Null => None,
                v => Some(v.as_u64()),
            },
            "{vid}"
        );
        assert_eq!(
            provider.validators_query_round,
            match exp_trace.get("validators_query_round") {
                Json::Null => None,
                v => Some(v.as_u64()),
            },
            "{vid}"
        );
        assert_eq!(
            provider.static_config_forced as u64,
            exp_trace.get("static_config_forced").as_u64(),
            "{vid}"
        );
        assert_eq!(
            provider.low_hb_called,
            exp_trace.get("low_heartbeat_called").as_bool(),
            "{vid}"
        );
        if provider.low_hb_called {
            assert_eq!(
                provider.low_hb_validators, expected_active_validators,
                "{vid}: low_heartbeat_count active_validators arg"
            );
        } else {
            assert!(provider.low_hb_validators.is_none(), "{vid}");
        }
        assert_eq!(
            provider.stakes_query_round,
            match exp_trace.get("stakes_query_round") {
                Json::Null => None,
                v => Some(v.as_u64()),
            },
            "{vid}"
        );
        let exp_pq: Vec<(u64, u64)> = exp_trace
            .get("proposer_queries")
            .as_arr()
            .iter()
            .map(|pair| {
                let a = pair.as_arr();
                (a[0].as_u64(), a[1].as_u64())
            })
            .collect();
        assert_eq!(provider.proposer_queries, exp_pq, "{vid}: proposer_queries");
        assert_eq!(
            provider.heartbeat_statuses_now,
            match exp_trace.get("heartbeat_statuses_now") {
                Json::Null => None,
                v => Some(decode_ts(v)),
            },
            "{vid}"
        );
        assert_eq!(
            provider.rotation_checked,
            exp_trace.get("rotation_checked").as_bool(),
            "{vid}"
        );
        if provider.rotation_checked {
            assert_eq!(
                provider.rotation_args,
                Some((initial_liner, wall_seq[1])),
                "{vid}: liner_rotation args"
            );
        } else {
            assert!(provider.rotation_args.is_none(), "{vid}");
        }
        assert_eq!(
            provider.opened_writer_path.as_deref(),
            match exp_trace.get("opened_writer_path") {
                Json::Null => None,
                Json::Str(s) => Some(s.as_str()),
                other => panic!("{vid}: bad opened_writer_path {other:?}"),
            },
            "{vid}"
        );
        assert_eq!(
            provider.flushed,
            exp_trace.get("flushed").as_bool(),
            "{vid}"
        );
        match exp_trace.get("home_alert") {
            Json::Null => assert!(provider.home_alert.is_none(), "{vid}"),
            ha => {
                let got = provider.home_alert.as_ref().expect("home alert logged");
                assert_eq!(got.round, ha.get("round").as_u64(), "{vid}");
                assert_eq!(
                    got.affected,
                    decode_addr_set(ha.get("affected_validators")),
                    "{vid}"
                );
                assert_eq!(
                    got.home_disconnected,
                    decode_nested_map(ha.get("home_disconnected")),
                    "{vid}"
                );
            }
        }
    }
}

#[test]
fn pure_helper_boundaries_match_node115_constants() {
    assert_eq!(DISCONNECTED_ROUND_GAP, 30_000);
    assert_eq!(NEXT_PROPOSERS_WINDOW, 20);
    assert_eq!(VALIDATOR_SET_FINAL_OFFSET, 2_000);
    assert_eq!(EXECUTION_FINAL_OFFSET, 200);
    assert_eq!(EXPENSIVE_STATUS_METRIC_ID, 0x16);
    assert!(DISCONNECTED_HOME_ALERT_PREFIX.starts_with("found disconnected validator pairs"));

    assert!(!is_pair_disconnected(100_000, 100_001));
    assert!(!is_pair_disconnected(100_000, 70_001));
    assert!(is_pair_disconnected(100_000, 70_000));
    assert!(is_pair_disconnected(30_000, 0));
    assert!(!is_pair_disconnected(29_999, 0));

    assert_eq!(compute_final_until(100, 100), 2_100);
    assert_eq!(compute_final_until(100, 5_000), 5_201);
    assert_eq!(compute_final_until(u64::MAX - 5, 0), u64::MAX);
    assert_eq!(compute_final_until(0, u64::MAX - 200), u64::MAX);

    assert_eq!(compute_horizon_margin(5_201, 6_000), -799);
    assert_eq!(compute_horizon_margin(u64::MAX, u64::MAX), 0);
    assert_eq!(compute_horizon_margin(u64::MAX, 500), i64::MAX - 500);

    assert_eq!(
        monotonic_elapsed_secs(
            StatusTimestamp {
                secs: 100,
                nanos: 900_000_000
            },
            StatusTimestamp {
                secs: 102,
                nanos: 150_000_000
            },
        )
        .to_bits(),
        1.25f64.to_bits()
    );
    assert_eq!(
        monotonic_elapsed_secs(
            StatusTimestamp {
                secs: 200,
                nanos: 0
            },
            StatusTimestamp {
                secs: 199,
                nanos: 999_999_999
            },
        )
        .to_bits(),
        0.0f64.to_bits()
    );
}
