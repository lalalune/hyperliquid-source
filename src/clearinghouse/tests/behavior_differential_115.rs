//! Live-emulated node #115 differential behavior test suite for `clearinghouse` (RE-007 / #3916).
//!
//! Every expected output in `vectors.tsv` is generated directly by executing pinned Linux x86-64
//! node #115 machine code (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! inside the offline interpreter `tools/x86_115.py`. This integration test replays all 240
//! vectors across all 13 core risk entrypoints (22 live `#115` FDEs) directly against the
//! clean-room Rust reconstruction in `clearinghouse` (and `node115-leverage-aggregate`).

use clearinghouse::leverage_aggregate;
use clearinghouse::liquidation::backstop_liquidate_position_allocation;
use clearinghouse::margin_comparison::compare_leverage;
use clearinghouse::margin_resolver::{resolve, CustomTables, Resolved, Store, StoredTable};
use clearinghouse::margin_tiers::{TierRow, TierStorage, TierTable};
use clearinghouse::margin_user_state::{
    available_margin_cross, available_margin_isolated, position_margin_summary, MarginRequirement,
    MarginTable, MarginTableStore, MarginTier, PositionMarginInput, PositionMarginSummary,
};
use clearinghouse::oracle_notional;
use clearinghouse::position_risk::{fold_account_positions, PositionRiskRecord};
use clearinghouse::position_summary::{backstop, maintenance, summary, Position, Summary};
use clearinghouse::spot_clearinghouse::{
    SpotClearinghouse, SpotClearinghouseError, SpotTokenSpec,
};
use std::collections::{BTreeMap, VecDeque};
use std::num::{NonZeroU32, NonZeroU8};
use std::panic::{catch_unwind, AssertUnwindSafe};

const VECTORS_TSV: &str =
    include_str!("../../../research/work-items/RE-007-node115-risk-behavior-differential/vectors.tsv");

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON value parser for `vectors.tsv` params_json
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Int(i128),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_i64(&self) -> i64 {
        match self {
            JVal::Int(v) => *v as i64,
            other => panic!("expected i64, got {other:?}"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            JVal::Int(v) => *v as u64,
            other => panic!("expected u64, got {other:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            JVal::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[JVal] {
        match self {
            JVal::Arr(v) => v,
            other => panic!("expected arr, got {other:?}"),
        }
    }
    fn get(&self, k: &str) -> &JVal {
        match self {
            JVal::Obj(m) => m.get(k).unwrap_or_else(|| panic!("missing key {k}")),
            other => panic!("expected obj, got {other:?}"),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn parse(&mut self) -> JVal {
        self.skip();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut map = BTreeMap::new();
                loop {
                    self.skip();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        return JVal::Obj(map);
                    }
                    let k = self.parse_str();
                    self.skip();
                    assert_eq!(self.b[self.i], b':');
                    self.i += 1;
                    let v = self.parse();
                    map.insert(k, v);
                    self.skip();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut arr = Vec::new();
                loop {
                    self.skip();
                    if self.b[self.i] == b']' {
                        self.i += 1;
                        return JVal::Arr(arr);
                    }
                    arr.push(self.parse());
                    self.skip();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    }
                }
            }
            b'n' => {
                assert_eq!(&self.b[self.i..self.i + 4], b"null");
                self.i += 4;
                JVal::Null
            }
            b't' => {
                assert_eq!(&self.b[self.i..self.i + 4], b"true");
                self.i += 4;
                JVal::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.b[self.i..self.i + 5], b"false");
                self.i += 5;
                JVal::Bool(false)
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
                JVal::Int(s.parse::<i128>().unwrap())
            }
            c => panic!("unexpected json char {}", c as char),
        }
    }
    fn parse_str(&mut self) -> String {
        self.skip();
        assert_eq!(self.b[self.i], b'"');
        self.i += 1;
        let start = self.i;
        while self.b[self.i] != b'"' {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).unwrap().to_string();
        self.i += 1;
        s
    }
}

fn parse_json(s: &str) -> JVal {
    Parser { b: s.as_bytes(), i: 0 }.parse()
}

// ---------------------------------------------------------------------------
// Helpers to build Rust clearinghouse fixtures matching emulate.py
// ---------------------------------------------------------------------------

fn parse_tiers(val: &JVal) -> Vec<(u64, u64, u8)> {
    val.as_arr()
        .iter()
        .map(|row| {
            let a = row.as_arr();
            (a[0].as_u64(), a[1].as_u64(), a[2].as_u64() as u8)
        })
        .collect()
}

fn build_tier_storage(tiers: &[(u64, u64, u8)], head: usize) -> TierStorage {
    let mut dq = VecDeque::with_capacity(tiers.len() + head + 2);
    for _ in 0..head {
        dq.push_back((
            0,
            TierRow {
                prefix: [0; 2],
                deduction: 0,
                leverage: NonZeroU8::new(1).unwrap(),
            },
        ));
    }
    for _ in 0..head {
        dq.pop_front();
    }
    for &(lb, ded, lev) in tiers {
        dq.push_back((
            lb,
            TierRow {
                prefix: [0; 2],
                deduction: ded,
                leverage: NonZeroU8::new(lev).unwrap(),
            },
        ));
    }
    TierStorage::Flat(dq)
}

fn custom_resolver_store(default_meta: u64) -> Store {
    let make = |tiers: &[(u64, u64, u8)], meta: u64| StoredTable {
        name: String::new(),
        tiers: build_tier_storage(tiers, 0),
        metadata: meta,
    };
    let mut custom = VecDeque::new();
    custom.push_back((50, make(&[(0, 0, 20), (1_000_000, 25_000, 10), (5_000_000, 275_000, 5)], 901)));
    custom.push_back((55, make(&[(0, 0, 50), (500_000, 5_000, 25)], 902)));
    custom.push_back((100, make(&[(0, 0, 10)], 903)));
    Store {
        prefix: [0; 6],
        custom: CustomTables::Flat(custom),
        unknown: 0,
        default_metadata: default_meta,
    }
}

fn custom_margin_table_store() -> MarginTableStore {
    let mut store = MarginTableStore::default();
    store.insert_custom(
        50,
        MarginTable::from_tiers([
            MarginTier { lower_bound: 0, max_leverage: 20, maintenance_deduction: 0 },
            MarginTier { lower_bound: 1_000_000, max_leverage: 10, maintenance_deduction: 25_000 },
            MarginTier { lower_bound: 5_000_000, max_leverage: 5, maintenance_deduction: 275_000 },
        ])
        .unwrap(),
    );
    store.insert_custom(
        55,
        MarginTable::from_tiers([
            MarginTier { lower_bound: 0, max_leverage: 50, maintenance_deduction: 0 },
            MarginTier { lower_bound: 500_000, max_leverage: 25, maintenance_deduction: 5_000 },
        ])
        .unwrap(),
    );
    store.insert_custom(
        100,
        MarginTable::from_tiers([MarginTier {
            lower_bound: 0,
            max_leverage: 10,
            maintenance_deduction: 0,
        }])
        .unwrap(),
    );
    store
}

fn req_mode(code: u64) -> MarginRequirement {
    match code {
        0 => MarginRequirement::Zero,
        1 => MarginRequirement::Initial,
        2 => MarginRequirement::Maintenance,
        3 => MarginRequirement::Backstop,
        4 => MarginRequirement::InitialCapped,
        other => panic!("unknown req_mode {other}"),
    }
}

fn strip_sat(s: &str) -> &str {
    match s.rsplit_once(":sat=") {
        Some((head, _)) => head,
        None => s,
    }
}

#[test]
fn replay_all_240_node115_emulated_risk_vectors() {
    let mut lines = VECTORS_TSV.lines();
    let header = lines.next().expect("vectors.tsv header");
    assert_eq!(header, "entrypoint\tfde_start\tcase_id\tparams_json\temulated_output");

    let mut replayed = 0usize;
    let mut by_ep: BTreeMap<String, usize> = BTreeMap::new();

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 5, "bad TSV row: {line}");
        let (ep, _fde, case_id, pjson, expected) = (cols[0], cols[1], cols[2], cols[3], cols[4]);
        let p = parse_json(pjson);
        *by_ep.entry(ep.to_string()).or_insert(0) += 1;
        replayed += 1;

        match ep {
            "first_tier" => {
                let tiers = parse_tiers(p.get("tiers"));
                let head = p.get("head").as_u64() as usize;
                let storage = build_tier_storage(&tiers, head);
                let tbl = TierTable { prefix: [0; 2], tiers: &storage };
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let row = tbl.first_tier();
                    format!("ok:{}:{}", row.deduction, row.leverage.get())
                }));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), expected, "{case_id}");
                }
            }

            "resolve" => {
                let tid = p.get("tid").as_u64() as u32;
                let default_meta = p.get("default_meta").as_u64();
                let store = custom_resolver_store(default_meta);
                let res = catch_unwind(AssertUnwindSafe(|| {
                    let resolved = resolve(&store, tid);
                    let row = TierTable { prefix: [0; 2], tiers: resolved.tiers }.first_tier();
                    let is_builtin = u8::from(tid < 50);
                    format!(
                        "ok:builtin={is_builtin}:meta={}:ft_ded={}:ft_lev={}",
                        resolved.metadata,
                        row.deduction,
                        row.leverage.get()
                    )
                }));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), expected, "{case_id}");
                }
            }

            "maint_margin" => {
                let tiers = parse_tiers(p.get("tiers"));
                let ntl = p.get("ntl").as_u64();
                let head = p.get("head").as_u64() as usize;
                let storage = build_tier_storage(&tiers, head);
                let resolved = Resolved { name: "", tiers: &storage, metadata: 0 };
                let res = catch_unwind(AssertUnwindSafe(|| format!("ok:{}", maintenance(&resolved, ntl))));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), strip_sat(expected), "{case_id}");
                }
            }

            "backstop_margin" => {
                let tiers = parse_tiers(p.get("tiers"));
                let ntl = p.get("ntl").as_u64();
                let head = p.get("head").as_u64() as usize;
                let storage = build_tier_storage(&tiers, head);
                let resolved = Resolved { name: "", tiers: &storage, metadata: 0 };
                let res = catch_unwind(AssertUnwindSafe(|| format!("ok:{}", backstop(&resolved, ntl))));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), strip_sat(expected), "{case_id}");
                }
            }

            "compare_lev" => {
                let lt = parse_tiers(p.get("left"));
                let rt = parse_tiers(p.get("right"));
                let ls = build_tier_storage(&lt, 0);
                let rs = build_tier_storage(&rt, 0);
                let lres = Resolved { name: "", tiers: &ls, metadata: 0 };
                let rres = Resolved { name: "", tiers: &rs, metadata: 0 };
                let code = compare_leverage(&lres, &rres) as u8;
                assert_eq!(format!("ok:{code}"), expected, "{case_id}");
            }

            "pos_summary" => {
                let mode = p.get("mode").as_u64() as u32;
                let lev = p.get("lev").as_u64() as u32;
                let bal = p.get("bal").as_i64();
                let size = p.get("size").as_i64();
                let tid = p.get("tid").as_u64() as u32;
                let mark = p.get("mark").as_i64();
                let rm = req_mode(p.get("req_mode").as_u64());
                let cap = p.get("cap").as_u64() as u8;

                // 1) Replay against `clearinghouse::position_summary::summary` (byte-matched impl)
                let store = custom_resolver_store(777);
                let pos = Position {
                    mode,
                    leverage: NonZeroU32::new(lev).unwrap(),
                    balance: bal,
                    size,
                    unknown: [0; 4],
                    table_id: tid,
                };
                let res = catch_unwind(AssertUnwindSafe(|| {
                    match summary(&pos, mark, rm, NonZeroU8::new(cap).unwrap(), &store) {
                        Summary::Cross(f) => format!("ok:cross:{}:{}:{}", f.0, f.1, f.2),
                        Summary::Isolated(d, f) => {
                            let d_bal = d.balance;
                            let d_req = d.requirement;
                            format!("ok:iso:{}:{}:{}:{}:{}", f.0, f.1, f.2, d_bal, d_req)
                        }
                    }
                }));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), strip_sat(expected), "{case_id} (position_summary::summary)");
                }

                // 2) Also replay against high-level `margin_user_state::position_margin_summary`
                let mt_store = custom_margin_table_store();
                let inp = PositionMarginInput {
                    is_isolated: mode == 1,
                    leverage: lev,
                    raw_usd: bal,
                    szi: size,
                    margin_table_id: tid,
                };
                let res2 = position_margin_summary(&inp, mark, rm, cap, &mt_store);
                if expected.starts_with("panic:") {
                    assert!(res2.is_err(), "{case_id}: expected Err in position_margin_summary");
                } else {
                    let got2 = match res2.unwrap() {
                        PositionMarginSummary::Cross { ntli, margin_required, ntl } => {
                            format!("ok:cross:{ntli}:{margin_required}:{ntl}")
                        }
                        PositionMarginSummary::Isolated {
                            account_value,
                            margin_used,
                            ntl,
                            raw_usd,
                            margin_required,
                            ..
                        } => format!(
                            "ok:iso:{account_value}:{margin_used}:{ntl}:{raw_usd}:{margin_required}"
                        ),
                    };
                    assert_eq!(got2, strip_sat(expected), "{case_id} (margin_user_state::position_margin_summary)");
                }
            }

            "cross_totals" => {
                let init_bal = p.get("bal").as_i64();
                let all_flag = p.get("all").as_u64() != 0;
                let rm = req_mode(p.get("req_mode").as_u64());
                let cap = p.get("cap").as_u64() as u8;
                let marks: Vec<i64> = p.get("marks").as_arr().iter().map(|v| v.as_i64()).collect();
                let mt_store = custom_margin_table_store();
                let mut val = init_bal;
                let mut req_sum: u64 = 0;
                let mut ntl_sum: u64 = 0;
                let mut bal_sum = init_bal;
                let mut failed = false;
                for row in p.get("positions").as_arr() {
                    let a = row.as_arr();
                    let (asset, mode, lev, iso_bal, size, tid) = (
                        a[0].as_u64() as usize,
                        a[1].as_u64() as u32,
                        a[2].as_u64() as u32,
                        a[3].as_i64(),
                        a[4].as_i64(),
                        a[5].as_u64() as u32,
                    );
                    if !all_flag && mode == 1 {
                        continue;
                    }
                    let Some(&mk) = marks.get(asset % 10_000) else {
                        failed = true;
                        break;
                    };
                    let inp = PositionMarginInput {
                        is_isolated: mode == 1,
                        leverage: lev,
                        raw_usd: iso_bal,
                        szi: size,
                        margin_table_id: tid,
                    };
                    match position_margin_summary(&inp, mk, rm, cap, &mt_store) {
                        Err(_) => {
                            failed = true;
                            break;
                        }
                        Ok(PositionMarginSummary::Cross { ntli, margin_required, ntl }) => {
                            val = val.saturating_add(ntli);
                            req_sum = req_sum.saturating_add(margin_required);
                            ntl_sum = ntl_sum.saturating_add(ntl);
                        }
                        Ok(PositionMarginSummary::Isolated {
                            account_value,
                            margin_used,
                            ntl,
                            raw_usd,
                            ..
                        }) => {
                            val = val.saturating_add(account_value);
                            req_sum = req_sum.saturating_add(margin_used as u64);
                            ntl_sum = ntl_sum.saturating_add(ntl);
                            bal_sum = bal_sum.saturating_add(raw_usd);
                        }
                    }
                }
                if expected.starts_with("panic:") {
                    assert!(failed, "{case_id}: expected failure ({expected})");
                } else {
                    assert!(!failed, "{case_id}: unexpected failure");
                    assert_eq!(format!("ok:{val}:{req_sum}:{ntl_sum}:{bal_sum}"), strip_sat(expected), "{case_id}");
                }
            }

            "avail_margin" => {
                let init_bal = p.get("bal").as_i64();
                let rm = req_mode(p.get("req_mode").as_u64());
                let cap = p.get("cap").as_u64() as u8;
                let marks: Vec<i64> = p.get("marks").as_arr().iter().map(|v| v.as_i64()).collect();
                let mt_store = custom_margin_table_store();
                let positions: Vec<(usize, PositionMarginInput)> = p
                    .get("positions")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        (
                            a[0].as_u64() as usize,
                            PositionMarginInput {
                                is_isolated: a[1].as_u64() == 1,
                                leverage: a[2].as_u64() as u32,
                                raw_usd: a[3].as_i64(),
                                szi: a[4].as_i64(),
                                margin_table_id: a[5].as_u64() as u32,
                            },
                        )
                    })
                    .collect();

                let res = match p.get("asset") {
                    JVal::Null => {
                        let mut val = init_bal;
                        let mut req_sum: u64 = 0;
                        let mut err = false;
                        for (asset, inp) in &positions {
                            if inp.is_isolated {
                                continue;
                            }
                            let Some(&mk) = marks.get(asset % 10_000) else {
                                err = true;
                                break;
                            };
                            match position_margin_summary(inp, mk, rm, cap, &mt_store) {
                                Ok(PositionMarginSummary::Cross { ntli, margin_required, .. }) => {
                                    val = val.saturating_add(ntli);
                                    req_sum = req_sum.saturating_add(margin_required);
                                }
                                _ => {
                                    err = true;
                                    break;
                                }
                            }
                        }
                        if err {
                            Err(())
                        } else {
                            i64::try_from(req_sum)
                                .map_err(|_| ())
                                .and_then(|r| available_margin_cross(val, r).map(|(v, _)| v).map_err(|_| ()))
                        }
                    }
                    JVal::Int(a) => {
                        let asset = *a as usize;
                        let found = positions.iter().find(|(k, _)| *k == asset).map(|(_, v)| v);
                        available_margin_isolated(asset, found, &marks, rm, cap, &mt_store)
                            .map(|(v, _)| v)
                            .map_err(|_| ())
                    }
                    other => panic!("unexpected asset {other:?}"),
                };
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(format!("ok:{}", res.unwrap()), strip_sat(expected), "{case_id}");
                }
            }

            "shortfall" => {
                let init_bal = p.get("bal").as_i64();
                let marks: Vec<i64> = p.get("marks").as_arr().iter().map(|v| v.as_i64()).collect();
                let positions: Vec<(u64, PositionRiskRecord)> = p
                    .get("positions")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        (
                            a[0].as_u64(),
                            PositionRiskRecord {
                                tag: a[1].as_u64() as u32,
                                divisor: a[2].as_u64() as u32,
                                stored_balance: a[3].as_i64(),
                                signed_size: a[4].as_i64(),
                                entry_ntl: 0,
                            },
                        )
                    })
                    .collect();
                let res = fold_account_positions(init_bal, &positions, &marks);
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    let out = res.unwrap();
                    assert_eq!(
                        format!("ok:{}:sat={}", out.required_equity, out.saturations),
                        expected,
                        "{case_id}"
                    );
                }
            }

            "oracle_notional" => {
                let head = p.get("head").as_u64() as usize;
                let asset = p.get("asset").as_u64();
                let marks: Vec<i64> = p.get("marks").as_arr().iter().map(|v| v.as_i64()).collect();
                let mut dq = VecDeque::with_capacity(p.get("entries").as_arr().len() + head + 2);
                for _ in 0..head {
                    dq.push_back((0u64, 0i64));
                }
                for _ in 0..head {
                    dq.pop_front();
                }
                for row in p.get("entries").as_arr() {
                    let a = row.as_arr();
                    dq.push_back((a[0].as_u64(), a[1].as_i64()));
                }
                let oracle_rows: Vec<oracle_notional::OracleRow> = marks
                    .iter()
                    .map(|&px| oracle_notional::OracleRow { prefix: [0; 4], mark: px, suffix: [0; 7] })
                    .collect();
                let st = oracle_notional::State {
                    prefix: [0; 30],
                    sizes: oracle_notional::Sizes::Flat(dq),
                    middle: [0; 7],
                    oracle: oracle_rows,
                };
                let res = catch_unwind(AssertUnwindSafe(|| match oracle_notional::notional(&st, asset) {
                    Some(v) => format!("some:{v}"),
                    None => "none".to_string(),
                }));
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    assert_eq!(res.unwrap(), expected, "{case_id}");
                }
            }

            "backstop_liq" => {
                let marks: Vec<i64> = p.get("marks").as_arr().iter().map(|v| v.as_i64()).collect();
                let tot = p.get("total_abs_ntl").as_u64();
                let init_pool = p.get("init_pool").as_i64();
                let mut rem_pool = p.get("rem_pool").as_i64();
                let asset = p.get("asset").as_u64() as usize;
                let size = p.get("size").as_i64();
                let res = backstop_liquidate_position_allocation(
                    asset,
                    size,
                    &marks,
                    tot,
                    init_pool,
                    &mut rem_pool,
                );
                if expected.starts_with("panic:") {
                    assert!(res.is_err(), "{case_id}: expected panic ({expected}), got {res:?}");
                } else {
                    let got = match res.unwrap() {
                        None => format!("none:rem={rem_pool}"),
                        Some(a) => {
                            format!(
                                "some:{}:{}:{}:{}:rem={rem_pool}",
                                a.asset, a.szi, a.liquidation_pnl, a.ntli
                            )
                        }
                    };
                    assert_eq!(got, strip_sat(expected), "{case_id}");
                    if let Ok(Some(a)) = backstop_liquidate_position_allocation(
                        asset,
                        size,
                        &marks,
                        tot,
                        init_pool,
                        &mut p.get("rem_pool").as_i64(),
                    ) {
                        let exp_sat = !expected.ends_with(":sat=0");
                        assert_eq!(a.saturated, exp_sat, "{case_id} saturation flag");
                    }
                }
            }

            "spot_before_gen" => {
                let tlen = p.get("tokens_len").as_u64() as usize;
                let tok = p.get("token").as_u64() as usize;
                let mut sc = SpotClearinghouse::default();
                for i in 0..tlen {
                    sc.tokens.push(SpotTokenSpec {
                        name: format!("T{i}"),
                        sz_decimals: 2,
                        wei_decimals: 8,
                    });
                }
                for ex in p.get("existing").as_arr() {
                    sc.token_to_max_supply.insert(ex.as_u64() as usize, 1);
                }
                let got = match sc.validate_token_before_genesis(tok) {
                    Ok(t) => format!("ok:{t}"),
                    Err(SpotClearinghouseError::InvalidToken(_)) => "err:oob".to_string(),
                    Err(SpotClearinghouseError::GenesisFailed(msg)) => format!("err:exists:{msg}"),
                    other => panic!("{case_id}: unexpected {other:?}"),
                };
                assert_eq!(got, expected, "{case_id}");
            }

            "lev_agg_upd" => {
                let up = p.get("user_present").as_bool();
                let ap = p.get("asset_present").as_bool();
                let init_agg = p.get("init_agg").as_u64();
                let price = p.get("price").as_u64();
                let bid_ntl = p.get("bid_ntl").as_u64();
                let ask_ntl = p.get("ask_ntl").as_u64();
                let bid_sz = p.get("bid_sz").as_u64();
                let ask_sz = p.get("ask_sz").as_u64();
                let size = p.get("size").as_i64();
                let old_lev = p.get("old_lev").as_u64() as u32;
                let new_lev = p.get("new_lev").as_u64() as u32;

                let user_addr = [0x11u8; 20];
                let mut users = leverage_aggregate::Users::new();
                let mut assets = leverage_aggregate::RowMap::new();
                assets.insert(
                    if ap { 7 } else { 8 },
                    leverage_aggregate::Row {
                        price,
                        side_values: [bid_ntl, ask_ntl],
                        side_quantities: [bid_sz, ask_sz],
                        size,
                        leverage: old_lev,
                    },
                );
                if up {
                    users.insert(
                        user_addr,
                        leverage_aggregate::User { assets, aggregate: init_agg },
                    );
                }
                leverage_aggregate::update(&mut users, &user_addr, 7, new_lev).unwrap();
                let (out_lev, out_agg) = if let Some(u) = users.get(&user_addr) {
                    let l = u.assets.values().next().unwrap().leverage;
                    (l, u.aggregate)
                } else {
                    (old_lev, init_agg)
                };
                assert_eq!(format!("ok:lev={out_lev}:agg={out_agg}"), strip_sat(expected), "{case_id}");
            }

            other => panic!("unhandled entrypoint {other}"),
        }
    }

    assert_eq!(replayed, 240, "expected all 240 live #115 vectors replayed");
    assert_eq!(by_ep.len(), 13, "expected all 13 entrypoints covered");
}
