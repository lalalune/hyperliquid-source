//! Differential verification of `clearinghouse::portfolio_margin_sim` against offline x86-64
//! emulation of Linux x86-64 `hl-node` `#115` (`0x2c64870..0x2c6597a` and `0x3f10c10..0x3f10ecf`).
//!
//! Reads every vector from
//! `research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/vectors.jsonl`
//! and checks exact equality across all outputs, saturation diagnostics, rejected-tag drops,
//! bole operation traces, and Location-tagged map writes.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use clearinghouse::portfolio_margin_sim::{
    merge_perp_collateral_and_spot, simulate_portfolio_margin, BoleOpKind, BoleOpOutcome,
    BoleOpRequest, BoleUserStateSnapshot, InsertLocation, PerpDexSeedEntry,
    PortfolioMarginSimError, PortfolioMarginSimInput, PortfolioMarginSimProvider, SatLogKind,
    SpotBalanceEntry, TaggedSeedResult, BOLE_RESERVES_PTR_OFFSET, DEFAULT_BOLE_USER_TAIL_WORD1,
    DIRECT_PROVIDER_RAW_CODE, MAX_SCALABLE_PERP_QTY, PERP_TO_SPOT_WEI_SCALE,
    TAGGED_PROVIDER_RAW_CODE, TAGGED_SEED_OK_TAG,
};
use clearinghouse::Address;

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/vectors.jsonl"
);

// ---------------------------------------------------------------------------
// Minimal dependency-free JSON parser (pure safe Rust)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool,
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_i128(&self) -> i128 {
        match self {
            JsonVal::Int(n) => *n,
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        u64::try_from(self.as_i128()).expect("expected u64")
    }

    fn as_i64(&self) -> i64 {
        i64::try_from(self.as_i128()).expect("expected i64")
    }

    fn as_u16(&self) -> u16 {
        u16::try_from(self.as_i128()).expect("expected u16")
    }

    fn as_u8(&self) -> u8 {
        u8::try_from(self.as_i128()).expect("expected u8")
    }

    fn is_null(&self) -> bool {
        matches!(self, JsonVal::Null)
    }

    fn field(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON field {key:?}"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        assert!(self.pos < self.bytes.len(), "unexpected EOF in JSON");
        self.bytes[self.pos]
    }

    fn expect(&mut self, ch: u8) {
        let got = self.peek();
        assert_eq!(got, ch, "expected {:?}, got {:?}", ch as char, got as char);
        self.pos += 1;
    }

    fn parse_val(&mut self) -> JsonVal {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_str()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                JsonVal::Bool
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                JsonVal::Bool
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                JsonVal::Null
            }
            b'-' | b'0'..=b'9' => JsonVal::Int(self.parse_int()),
            other => panic!("unexpected JSON byte: {:?}", other as char),
        }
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
                    other => panic!("unsupported JSON escape: {:?}", other as char),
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
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("utf8 int");
        s.parse::<i128>()
            .unwrap_or_else(|e| panic!("invalid JSON int {s:?}: {e}"))
    }

    fn parse_arr(&mut self) -> JsonVal {
        self.expect(b'[');
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return JsonVal::Arr(items);
        }
        loop {
            items.push(self.parse_val());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return JsonVal::Arr(items);
                }
                other => panic!("expected ',' or ']' in JSON array, got {:?}", other as char),
            }
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            let k = self.parse_str();
            self.expect(b':');
            let v = self.parse_val();
            map.insert(k, v);
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return JsonVal::Obj(map);
                }
                other => panic!("expected ',' or '}}' in JSON obj, got {:?}", other as char),
            }
        }
    }
}

fn parse_json_line(line: &str) -> JsonVal {
    let mut p = JsonParser::new(line);
    let val = p.parse_val();
    p.skip_ws();
    assert_eq!(p.pos, p.bytes.len(), "trailing bytes in JSON line");
    val
}

fn parse_hex_address(hex: &str) -> Address {
    assert_eq!(hex.len(), 40, "address hex must be 40 chars");
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("valid hex byte");
    }
    out
}

fn parse_bole_user_snapshot(v: &JsonVal) -> BoleUserStateSnapshot {
    let kind = v.field("kind").as_str();
    let mut entries = BTreeMap::new();
    for item in v.field("entries").as_arr() {
        let a = item.as_arr();
        assert_eq!(a.len(), 5);
        entries.insert(
            a[0].as_u64(),
            [a[1].as_u64(), a[2].as_u64(), a[3].as_u64(), a[4].as_u64()],
        );
    }
    let tail_arr = v.field("tail").as_arr();
    assert_eq!(tail_arr.len(), 3);
    BoleUserStateSnapshot {
        entries,
        tail_words: [
            tail_arr[0].as_u64(),
            tail_arr[1].as_u64(),
            tail_arr[2].as_u64(),
        ],
        corrupt_btree_null_root: kind == "btree_null_root",
    }
}

fn parse_bole_op_outcome(v: &JsonVal) -> BoleOpOutcome {
    match v.field("kind").as_str() {
        "error" => BoleOpOutcome::Error,
        "noop" => BoleOpOutcome::Noop,
        "applied" => {
            let reserve_tag = v.as_obj().get("reserve_tag").map_or(0u64, JsonVal::as_u64);
            let reserve_seed = v.field("reserve_seed").as_u64();
            let mut reserve_words = [0u64; 22];
            reserve_words[0] = reserve_tag;
            for (i, word) in reserve_words.iter_mut().enumerate().skip(1) {
                *word = reserve_seed.wrapping_add(i as u64);
            }
            let mut entries = BTreeMap::new();
            if let Some(arr) = v.as_obj().get("new_user_entries") {
                for item in arr.as_arr() {
                    let a = item.as_arr();
                    entries.insert(
                        a[0].as_u64(),
                        [a[1].as_u64(), a[2].as_u64(), a[3].as_u64(), a[4].as_u64()],
                    );
                }
            }
            let tail_words = if let Some(t) = v.as_obj().get("new_user_tail") {
                let a = t.as_arr();
                [a[0].as_u64(), a[1].as_u64(), a[2].as_u64()]
            } else {
                [0, DEFAULT_BOLE_USER_TAIL_WORD1, 0]
            };
            let new_user_kind = v
                .as_obj()
                .get("new_user_kind")
                .map_or("vecdeque", JsonVal::as_str);
            BoleOpOutcome::Applied {
                new_user_state: BoleUserStateSnapshot {
                    entries,
                    tail_words,
                    corrupt_btree_null_root: new_user_kind == "btree_null_root",
                },
                reserve_token: v.field("reserve_token").as_u64(),
                reserve_words: Box::new(reserve_words),
                amount: v.field("amount").as_u64(),
            }
        }
        other => panic!("unknown bole op kind {other:?}"),
    }
}

fn sat_log_name(k: SatLogKind) -> &'static str {
    match k {
        SatLogKind::SignedAddOverflow => "SignedAddOverflow",
        SatLogKind::UnsignedAddOverflow => "UnsignedAddOverflow",
        SatLogKind::WeiSubUnderflow => "WeiSubUnderflow",
    }
}

fn insert_loc_name(loc: InsertLocation) -> &'static str {
    match loc {
        InsertLocation::SeedPerEntry => "SeedPerEntry",
        InsertLocation::DirectResidualSurplus => "DirectResidualSurplus",
        InsertLocation::DirectResidualShortfall => "DirectResidualShortfall",
        InsertLocation::BoleResidualSurplus => "BoleResidualSurplus",
        InsertLocation::BoleResidualShortfall => "BoleResidualShortfall",
    }
}

struct ScriptedProvider {
    expected_user: Address,
    expected_mode: u8,
    expected_dexs: Vec<PerpDexSeedEntry>,
    direct_values: Vec<i64>,
    tagged_results: Vec<TaggedSeedResult>,
    bole_outcomes: Vec<BoleOpOutcome>,
    bole_cursor: usize,
    observed_bole_ops: Vec<(u64, u64, Option<u64>)>,
}

impl PortfolioMarginSimProvider for ScriptedProvider {
    fn direct_seed_value(
        &mut self,
        dex_index: usize,
        entry: PerpDexSeedEntry,
        user: Address,
        raw_code: u32,
    ) -> i64 {
        assert_eq!(user, self.expected_user);
        assert_eq!(raw_code, DIRECT_PROVIDER_RAW_CODE);
        assert_eq!(entry, self.expected_dexs[dex_index]);
        self.direct_values[dex_index]
    }

    fn tagged_seed_value(
        &mut self,
        dex_index: usize,
        entry: PerpDexSeedEntry,
        user: Address,
        raw_code: u32,
    ) -> TaggedSeedResult {
        assert_eq!(user, self.expected_user);
        assert_eq!(raw_code, TAGGED_PROVIDER_RAW_CODE);
        assert_eq!(entry, self.expected_dexs[dex_index]);
        self.tagged_results[dex_index]
    }

    fn simulate_bole_op(
        &mut self,
        req: BoleOpRequest,
        _sim_bole_user: &BoleUserStateSnapshot,
        _sim_reserve_overrides: &BTreeMap<u64, [u64; 22]>,
    ) -> BoleOpOutcome {
        assert_eq!(req.user, self.expected_user);
        assert_eq!(req.mode_flag, self.expected_mode);
        self.observed_bole_ops
            .push((req.op as u64, req.token, req.amount));
        let outcome = self.bole_outcomes[self.bole_cursor].clone();
        self.bole_cursor += 1;
        outcome
    }
}

#[test]
fn replay_all_node115_portfolio_margin_sim_vectors() {
    let mut sim_count = 0usize;
    let mut merge_count = 0usize;

    for raw_line in VECTORS_JSONL.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let rec = parse_json_line(line);
        let target = rec.field("target").as_str();
        let name = rec.field("name").as_str();
        let inp = rec.field("input");
        let exp = rec.field("output");

        if target == "0x3f10c10" {
            merge_count += 1;
            let mut collateral_totals = BTreeMap::new();
            for pair in inp.field("collateral_totals").as_arr() {
                let a = pair.as_arr();
                collateral_totals.insert(a[0].as_u64(), a[1].as_i64());
            }
            let mut spot_available = BTreeMap::new();
            for pair in inp.field("spot_available").as_arr() {
                let a = pair.as_arr();
                spot_available.insert(a[0].as_u64(), a[1].as_u64());
            }
            let mut sat_logs = Vec::new();
            let (neg_coll, spot_out) =
                merge_perp_collateral_and_spot(&collateral_totals, spot_available, &mut sat_logs);

            assert_eq!(exp.field("status").as_str(), "ok", "{name}");
            let exp_neg: BTreeMap<u64, u64> = exp
                .field("neg_collateral")
                .as_arr()
                .iter()
                .map(|p| {
                    let a = p.as_arr();
                    (a[0].as_u64(), a[1].as_u64())
                })
                .collect();
            let exp_spot: BTreeMap<u64, u64> = exp
                .field("spot_available")
                .as_arr()
                .iter()
                .map(|p| {
                    let a = p.as_arr();
                    (a[0].as_u64(), a[1].as_u64())
                })
                .collect();
            let exp_sat: Vec<&str> = exp
                .field("sat_logs")
                .as_arr()
                .iter()
                .map(JsonVal::as_str)
                .collect();
            let got_sat: Vec<&str> = sat_logs.into_iter().map(sat_log_name).collect();

            assert_eq!(neg_coll, exp_neg, "{name}: neg_collateral mismatch");
            assert_eq!(spot_out, exp_spot, "{name}: spot_available mismatch");
            assert_eq!(got_sat, exp_sat, "{name}: sat_logs mismatch");
            continue;
        }

        assert_eq!(target, "0x2c64870", "unexpected target {target} in {name}");
        sim_count += 1;

        let user = parse_hex_address(inp.field("user_hex").as_str());
        let mode_flag = inp.field("mode_flag").as_u8();
        let include_hold = inp.field("include_hold").as_u8() != 0;
        let enable_bole_simulation = inp.field("enable_bole").as_u8() != 0;

        let mut perp_dexs = Vec::new();
        let mut direct_values = Vec::new();
        let mut tagged_results = Vec::new();
        for item in inp.field("perp_dexs").as_arr() {
            let a = item.as_arr();
            assert_eq!(a.len(), 4);
            perp_dexs.push(PerpDexSeedEntry {
                dex_id: a[0].as_u64(),
                collateral_token: a[1].as_u64(),
                provider_flag: a[2].as_u8(),
            });
            if mode_flag == 0 {
                direct_values.push(a[3].as_i64());
            } else {
                let tv = a[3].as_arr();
                let tag = tv[0].as_u16();
                let val = tv[1].as_i64();
                if tag == TAGGED_SEED_OK_TAG {
                    tagged_results.push(TaggedSeedResult::Accepted { value: val });
                } else {
                    tagged_results.push(TaggedSeedResult::Rejected { tag });
                }
            }
        }

        let pool_storage = inp.field("pool_storage").as_str();
        let bole_user_state = if inp.field("bole_user").is_null() || pool_storage == "btree_empty" {
            None
        } else {
            Some(parse_bole_user_snapshot(inp.field("bole_user")))
        };

        let spot_table_mode = inp.field("spot_table_mode").as_str();
        let spot_balances = if inp.field("spot_user").is_null()
            || matches!(spot_table_mode, "empty" | "single_miss" | "hash_miss")
        {
            None
        } else {
            let entries = inp
                .field("spot_user")
                .field("entries")
                .as_arr()
                .iter()
                .map(|row| {
                    let a = row.as_arr();
                    SpotBalanceEntry {
                        token: a[0].as_u64(),
                        total: a[1].as_u64(),
                        hold: a[2].as_u64(),
                        entry_ntl: a[3].as_u64(),
                    }
                })
                .collect();
            Some(entries)
        };

        let bole_outcomes: Vec<BoleOpOutcome> = inp
            .field("bole_ops")
            .as_arr()
            .iter()
            .map(parse_bole_op_outcome)
            .collect();

        let expected_dexs = perp_dexs.clone();
        let sim_input = PortfolioMarginSimInput {
            user,
            mode_flag,
            include_hold,
            enable_bole_simulation,
            perp_dexs,
            bole_user_state,
            spot_balances,
        };
        let mut provider = ScriptedProvider {
            expected_user: user,
            expected_mode: mode_flag,
            expected_dexs,
            direct_values,
            tagged_results,
            bole_outcomes,
            bole_cursor: 0,
            observed_bole_ops: Vec::new(),
        };

        let result = simulate_portfolio_margin(&sim_input, &mut provider);
        match exp.field("status").as_str() {
            "panic" => {
                assert_eq!(
                    result,
                    Err(PortfolioMarginSimError::BTreeMapNullRootPanic),
                    "{name}: expected BTreeMapNullRootPanic"
                );
                assert_eq!(
                    exp.field("handler").as_str(),
                    "0x1680c10",
                    "{name}: unexpected panic handler"
                );
                assert_eq!(
                    exp.field("location").as_str(),
                    "library/alloc/src/collections/btree/map.rs:306:46",
                    "{name}: unexpected panic location"
                );
            }
            "ok" => {
                let got = result.unwrap_or_else(|e| panic!("{name}: unexpected err {e:?}"));
                assert_eq!(
                    got.bole_reserves_ptr_offset,
                    exp.field("bole_reserves_ptr_offset").as_u64(),
                    "{name}: reserves offset"
                );
                assert_eq!(got.bole_reserves_ptr_offset, BOLE_RESERVES_PTR_OFFSET);

                let exp_per_dex: BTreeMap<u64, i64> = exp
                    .field("per_dex_balances")
                    .as_arr()
                    .iter()
                    .map(|p| {
                        let a = p.as_arr();
                        (a[0].as_u64(), a[1].as_i64())
                    })
                    .collect();
                assert_eq!(
                    got.per_dex_balances, exp_per_dex,
                    "{name}: per_dex_balances"
                );

                let exp_bole_obj = exp.field("sim_bole_user");
                let exp_bole_entries: BTreeMap<u64, [u64; 4]> = exp_bole_obj
                    .field("entries")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        (
                            a[0].as_u64(),
                            [a[1].as_u64(), a[2].as_u64(), a[3].as_u64(), a[4].as_u64()],
                        )
                    })
                    .collect();
                let exp_tail_arr = exp_bole_obj.field("tail_words").as_arr();
                let exp_tail = [
                    exp_tail_arr[0].as_u64(),
                    exp_tail_arr[1].as_u64(),
                    exp_tail_arr[2].as_u64(),
                ];
                assert_eq!(
                    got.sim_bole_user.entries, exp_bole_entries,
                    "{name}: sim_bole_user.entries"
                );
                assert_eq!(
                    got.sim_bole_user.tail_words, exp_tail,
                    "{name}: sim_bole_user.tail_words"
                );

                let exp_reserves: BTreeMap<u64, [u64; 22]> = exp
                    .field("sim_reserve_overrides")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        let tok = a[0].as_u64();
                        let words_arr = a[1].as_arr();
                        assert_eq!(words_arr.len(), 22);
                        let mut w = [0u64; 22];
                        for (i, slot) in w.iter_mut().enumerate() {
                            *slot = words_arr[i].as_u64();
                        }
                        (tok, w)
                    })
                    .collect();
                assert_eq!(
                    got.sim_reserve_overrides, exp_reserves,
                    "{name}: sim_reserve_overrides"
                );

                let exp_spot: BTreeMap<u64, u64> = exp
                    .field("spot_available")
                    .as_arr()
                    .iter()
                    .map(|p| {
                        let a = p.as_arr();
                        (a[0].as_u64(), a[1].as_u64())
                    })
                    .collect();
                assert_eq!(got.spot_available, exp_spot, "{name}: spot_available");

                let exp_short: BTreeMap<u64, u64> = exp
                    .field("shortfalls")
                    .as_arr()
                    .iter()
                    .map(|p| {
                        let a = p.as_arr();
                        (a[0].as_u64(), a[1].as_u64())
                    })
                    .collect();
                assert_eq!(got.shortfalls, exp_short, "{name}: shortfalls");

                let exp_sat: Vec<&str> = exp
                    .field("sat_logs")
                    .as_arr()
                    .iter()
                    .map(JsonVal::as_str)
                    .collect();
                let got_sat: Vec<&str> = got.sat_logs.iter().copied().map(sat_log_name).collect();
                assert_eq!(got_sat, exp_sat, "{name}: sat_logs");

                let exp_drops: Vec<u16> = exp
                    .field("rejected_tagged_drops")
                    .as_arr()
                    .iter()
                    .map(JsonVal::as_u16)
                    .collect();
                assert_eq!(
                    got.rejected_tagged_drops, exp_drops,
                    "{name}: rejected_tagged_drops"
                );

                let exp_bole_trace: Vec<(u64, u64, Option<u64>)> = exp
                    .field("bole_op_trace")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        let op = a[0].as_u64();
                        let tok = a[1].as_u64();
                        let amt = if a[2].is_null() {
                            None
                        } else {
                            Some(a[2].as_u64())
                        };
                        (op, tok, amt)
                    })
                    .collect();
                let got_bole_trace: Vec<(u64, u64, Option<u64>)> = got
                    .bole_op_trace
                    .iter()
                    .map(|&(op, tok, amt)| (op as u64, tok, amt))
                    .collect();
                assert_eq!(got_bole_trace, exp_bole_trace, "{name}: bole_op_trace");
                assert_eq!(
                    provider.observed_bole_ops, exp_bole_trace,
                    "{name}: observed provider BoleOpRequest trace"
                );

                let exp_locs: Vec<(&str, u64, u64)> = exp
                    .field("insert_locations")
                    .as_arr()
                    .iter()
                    .map(|row| {
                        let a = row.as_arr();
                        (a[0].as_str(), a[1].as_u64(), a[2].as_u64())
                    })
                    .collect();
                let got_locs: Vec<(&str, u64, u64)> = got
                    .insert_locations
                    .iter()
                    .map(|&(loc, k, v)| (insert_loc_name(loc), k, v))
                    .collect();
                assert_eq!(got_locs, exp_locs, "{name}: insert_locations");
                assert_eq!(
                    provider.bole_cursor,
                    provider.bole_outcomes.len(),
                    "{name}: unconsumed scripted bole outcomes"
                );
            }
            other => panic!("unexpected status {other:?} in {name}"),
        }
    }

    assert_eq!(sim_count, 16, "expected exactly 16 0x2c64870 vectors");
    assert_eq!(merge_count, 5, "expected exactly 5 0x3f10c10 vectors");
}

#[test]
fn node115_portfolio_margin_sim_abi_constants_match() {
    assert_eq!(BoleOpKind::Borrow as u64, 0);
    assert_eq!(BoleOpKind::Supply as u64, 1);
    assert_eq!(BoleOpKind::Repay as u64, 2);
    assert_eq!(BoleOpKind::Withdraw as u64, 3);
    assert_eq!(TAGGED_SEED_OK_TAG, 0x01a2);
    assert_eq!(PERP_TO_SPOT_WEI_SCALE, 100);
    assert_eq!(MAX_SCALABLE_PERP_QTY, 184_467_440_737_095_516);
    assert_eq!(BOLE_RESERVES_PTR_OFFSET, 0x6c8);
    assert_eq!(DEFAULT_BOLE_USER_TAIL_WORD1, 0x00f6_401a);
}
