#![forbid(unsafe_code)]

//! Differential byte-for-byte replay of every offline `#115` emulated vector in
//! `research/work-items/RE-007-i3916-oracle-close-emulation-115/vectors.jsonl`
//! against `clearinghouse::oracle_close` (`0x447fe90`, `0x44859a0`, `0x3c0c8b0`)
//! and `SpotFillDeltaAccumulator::record_side_fill` (`0x3d4e560`).

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::margin_user_state::MarginRequirement;
use clearinghouse::oracle_close::{
    apply_perp_trade, apply_spot_trade, max_trade_sz_with_and_without_margin_table_sz,
    ClearinghouseFault, DivideByZeroSite, MaxTradeKind, MaxTradeRequest, OpenOrderAssetRow,
    OpenOrderUserLedger, OraclePriceRow, PerpAssetMeta, PerpClearinghouseState, PerpFeeQuote,
    PerpPosition, PerpTradeFill, PerpUserAccount, SpotDeployerShare, SpotFeeQuote, SpotPairMeta,
    SpotTradeFill, SpotTradeState, TradeMarginTable, TradeMarginTableStore, TradeSide,
    TradeTierRow,
};
use clearinghouse::spot_clearinghouse::{
    SpotBalance, SpotClearinghouse, SpotFillDeltaAccumulator, SpotSideFillInput, SpotTokenSpec,
};
use clearinghouse::Address;

const VECTORS_JSONL: &str =
    include_str!("../../../research/work-items/RE-007-i3916-oracle-close-emulation-115/vectors.jsonl");

const STD_USER: Address = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const PRIVILEGED_USER: Address = [
    0x01, 0x04, 0x61, 0xc1, 0x4e, 0x14, 0x6a, 0xc3, 0x5f, 0xe4, 0x22, 0x71, 0xbd, 0xc1, 0x13,
    0x4e, 0xe3, 0x1c, 0x70, 0x3a,
];
const PERP_USERS: [Address; 4] = [
    [0x11; 20],
    [0x22; 20],
    PRIVILEGED_USER,
    [0x33; 20],
];
const SPOT_USERS: [Address; 4] = [[1; 20], [2; 20], [3; 20], [4; 20]];

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for vectors.jsonl
// ---------------------------------------------------------------------------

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
            other => panic!("expected json object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected json array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected json string, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected json bool, got {other:?}"),
        }
    }

    fn as_i128(&self) -> i128 {
        match self {
            Json::Int(n) => *n,
            other => panic!("expected json int, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        i64::try_from(self.as_i128()).expect("i64 range")
    }

    fn as_u64(&self) -> u64 {
        u64::try_from(self.as_i128()).expect("u64 range")
    }

    fn as_f64(&self) -> f64 {
        match self {
            Json::Float(f) => *f,
            Json::Int(n) => *n as f64,
            other => panic!("expected json float, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    fn get(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing key {key:?}"))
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

    fn parse(&mut self) -> Json {
        self.skip_ws();
        match self.bytes[self.pos] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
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
            _ => self.parse_num(),
        }
    }

    fn parse_str(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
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
                    other => panic!("unsupported escape: {}", other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated json string");
    }

    fn parse_num(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let mut is_float = false;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if is_float {
            Json::Float(s.parse::<f64>().unwrap())
        } else {
            Json::Int(s.parse::<i128>().unwrap())
        }
    }

    fn parse_arr(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'[');
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.parse());
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                c => panic!("unexpected byte in array: {}", c as char),
            }
        }
    }

    fn parse_obj(&mut self) -> Json {
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.skip_ws();
            assert_eq!(self.bytes[self.pos], b':');
            self.pos += 1;
            let v = self.parse();
            map.insert(k, v);
            self.skip_ws();
            match self.bytes[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                c => panic!("unexpected byte in object: {}", c as char),
            }
        }
    }
}

fn load_vectors() -> Vec<Json> {
    VECTORS_JSONL
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| Parser::new(l).parse())
        .collect()
}

// ---------------------------------------------------------------------------
// 0x447fe90 replay
// ---------------------------------------------------------------------------

fn replay_limit_vector(rec: &Json) {
    let name = rec.get("name").as_str();
    let inp = rec.get("input");
    let exp = rec.get("output");

    let asset = inp.get("asset").as_u64();
    let dex = asset / 10_000;
    let local = (asset % 10_000) as usize;
    let isolated = inp.get("isolated").as_i64() != 0;

    let mut asset_metas = vec![
        PerpAssetMeta {
            margin_table_id: 50,
            only_isolated: false,
        };
        2
    ];
    asset_metas[local].only_isolated = isolated;

    let oracle_rows = if inp.get("oracle_present").as_i64() != 0 {
        let mut rows = vec![OraclePriceRow::with_mark(inp.get("peer_mark").as_i64()); 2];
        let ts = inp.get("oracle_ts").as_u64();
        rows[local] = OraclePriceRow {
            spot_px: inp.get("oracle_spot").as_i64(),
            spot_ts_secs: ts,
            mark_px: inp.get("oracle_mark").as_i64(),
            mark_ts_secs: ts,
            ext_px: inp.get("oracle_ext").as_i64(),
            ext_ts_secs: ts,
        };
        rows
    } else {
        Vec::new()
    };

    let mut tiers50 = vec![TradeTierRow {
        lower_bound: 0,
        cap: if inp.get("cap").as_i128() < 0 {
            None
        } else {
            Some(inp.get("cap").as_u64())
        },
        maintenance_deduction: 0,
        max_leverage: inp.get("tier").as_u64() as u8,
    }];
    let tier2 = inp.get("tier2").as_u64();
    if tier2 > 0 {
        tiers50.push(TradeTierRow {
            lower_bound: inp.get("threshold").as_u64(),
            cap: if inp.get("cap2").as_i128() < 0 {
                None
            } else {
                Some(inp.get("cap2").as_u64())
            },
            maintenance_deduction: inp.get("deduction").as_u64(),
            max_leverage: tier2 as u8,
        });
    }
    let mut custom = BTreeMap::new();
    custom.insert(50, TradeMarginTable { tiers: tiers50 });
    custom.insert(
        51,
        TradeMarginTable {
            tiers: vec![TradeTierRow {
                lower_bound: 0,
                cap: Some(2_500_000),
                maintenance_deduction: 0,
                max_leverage: 7,
            }],
        },
    );

    let user = if inp.get("privileged").as_i64() != 0 {
        PRIVILEGED_USER
    } else {
        STD_USER
    };

    let mut accounts = BTreeMap::new();
    let lev = inp.get("leverage").as_i64();
    if lev != -2 {
        let mut positions = BTreeMap::new();
        if lev >= 0 {
            positions.insert(
                asset,
                PerpPosition {
                    is_isolated: isolated,
                    leverage: lev as u32,
                    raw_usd: inp.get("raw_usd").as_i64(),
                    szi: inp.get("pos").as_i64(),
                    funding_a: 0,
                    funding_b: 0,
                    funding_c: 0,
                    entry_ntl: 0,
                    margin_table_id: 50 + inp.get("stale_table").as_u64() as u32,
                },
            );
        }
        let peer_pos = inp.get("peer_pos").as_i64();
        if peer_pos != 0 {
            positions.insert(
                asset ^ 1,
                PerpPosition {
                    is_isolated: false,
                    leverage: 8,
                    raw_usd: 0,
                    szi: peer_pos,
                    funding_a: 0,
                    funding_b: 0,
                    funding_c: 0,
                    entry_ntl: 0,
                    margin_table_id: 50,
                },
            );
        }
        accounts.insert(
            user,
            PerpUserAccount {
                cross_balance: inp.get("cash").as_i64(),
                positions,
            },
        );
    }

    let mut open_orders = BTreeMap::new();
    let oo_present = inp.get("oo_present").as_i64();
    if oo_present >= 0 {
        let mut assets = BTreeMap::new();
        if oo_present > 0 {
            assets.insert(
                asset,
                OpenOrderAssetRow {
                    mark_px: inp.get("old_mark").as_u64(),
                    side_values: [inp.get("bid_ntl").as_u64(), inp.get("ask_ntl").as_u64()],
                    side_quantities: [inp.get("bid_sz").as_u64(), inp.get("ask_sz").as_u64()],
                    size: inp.get("old_pos").as_i64(),
                    leverage: inp.get("old_lev").as_u64() as u32,
                },
            );
        }
        open_orders.insert(
            user,
            OpenOrderUserLedger {
                assets,
                aggregate: inp.get("aggregate").as_u64(),
            },
        );
    }

    let ch = PerpClearinghouseState {
        dex_id: dex,
        is_main_dex: dex == 0,
        hip3_fee_scales: None,
        max_cross_leverage: inp.get("default_max_lev").as_u64() as u8,
        asset_metas,
        oracle_rows,
        margin_tables: TradeMarginTableStore { custom },
        accounts,
        open_orders,
        absolute_sizes: BTreeMap::new(),
        recent_oi: BTreeMap::new(),
        active_users: BTreeSet::new(),
        touched_users: BTreeSet::new(),
        fee_counter_a: 0,
        fee_counter_b: 0,
    };

    let side = if inp.get("side").as_i64() == 0 {
        TradeSide::Bid
    } else {
        TradeSide::Ask
    };
    let kind = if inp.get("kind").as_i64() == 0 {
        MaxTradeKind::Match
    } else {
        MaxTradeKind::Resting {
            lots: inp.get("quantity").as_u64(),
            reduce_only: inp.get("reduce_only").as_i64() != 0,
        }
    };
    let extra = inp.get("extra_margin").as_i64();
    let req = MaxTradeRequest {
        asset,
        user,
        side,
        price: inp.get("price").as_u64(),
        kind,
        fee_rate: inp.get("fee_rate").as_f64(),
        extra_balance: if extra != 0 { Some(extra) } else { None },
    };

    let got = max_trade_sz_with_and_without_margin_table_sz(&ch, &req);
    match exp.get("status").as_str() {
        "ok" => {
            let out = got.unwrap_or_else(|e| panic!("{name}: expected ok, got fault {e:?}"));
            let want_with = exp.get("with_cap").as_u64();
            let want_without = exp.get("without_cap").as_u64();
            assert_eq!(
                (out.with_margin_table_sz, out.without_margin_table_sz),
                (want_with, want_without),
                "{name}: 0x447fe90 mismatch"
            );
        }
        "div_zero" => {
            let pc = exp.get("pc").as_str();
            let want_site = match pc {
                "0x448003f" | "0x4480046" => DivideByZeroSite::TierCap,
                "0x4480c43" | "0x4480c4a" => DivideByZeroSite::OpenOrderDebit,
                other => panic!("{name}: unexpected div_zero pc {other}"),
            };
            assert_eq!(
                got,
                Err(ClearinghouseFault::DivideByZero { site: want_site }),
                "{name}: 0x447fe90 div_zero site mismatch"
            );
        }
        "panic" => {
            let loc = exp.get("location").as_str();
            match loc {
                "l1/src/clearinghouse/oracle/oracle.rs:433:18" => {
                    assert!(
                        matches!(got, Err(ClearinghouseFault::OracleIndexOutOfBounds { .. })),
                        "{name}: expected OracleIndexOutOfBounds, got {got:?}"
                    );
                }
                "l1/src/clearinghouse/position.rs:204:57" => {
                    assert_eq!(
                        got,
                        Err(ClearinghouseFault::InvalidMarkOrNotionalOverflow),
                        "{name}: expected InvalidMarkOrNotionalOverflow, got {got:?}"
                    );
                }
                "l1/src/qtys/mod.rs:847:1" => {
                    assert!(
                        matches!(got, Err(ClearinghouseFault::NegativeMarginUsed(_))),
                        "{name}: expected NegativeMarginUsed, got {got:?}"
                    );
                }
                other => panic!("{name}: unexpected panic location {other}"),
            }
        }
        other => panic!("{name}: unexpected status {other}"),
    }
}

// ---------------------------------------------------------------------------
// 0x44859a0 replay
// ---------------------------------------------------------------------------

fn replay_perp_apply_vector(rec: &Json) {
    let name = rec.get("name").as_str();
    let inp = rec.get("input");
    let exp = rec.get("output");

    let asset = inp.get("asset").as_u64();
    let dex = asset / 10_000;
    let local = (asset % 10_000) as usize;
    let price = inp.get("price").as_u64();
    let lots = inp.get("lots").as_u64();
    let bid_missing = inp.get("bid_missing_pos").as_i64() != 0;
    let ask_missing = inp.get("ask_missing_pos").as_i64() != 0;
    let bid_iso = inp.get("bid_isolated").as_i64() != 0;
    let ask_iso = inp.get("ask_isolated").as_i64() != 0;

    let mut asset_metas = vec![
        PerpAssetMeta {
            margin_table_id: 50,
            only_isolated: false,
        };
        2
    ];
    if bid_missing || ask_missing {
        asset_metas[local].only_isolated = if bid_missing { bid_iso } else { ask_iso };
    }

    let oracle_rows = if inp.get("oracle_present").as_i64() != 0 {
        let mut rows = vec![OraclePriceRow::with_mark(10_000); 2];
        let ts = inp.get("oracle_ts").as_u64();
        rows[local] = OraclePriceRow {
            spot_px: inp.get("oracle_spot").as_i64(),
            spot_ts_secs: ts,
            mark_px: inp.get("oracle_mark").as_i64(),
            mark_ts_secs: ts,
            ext_px: inp.get("oracle_ext").as_i64(),
            ext_ts_secs: ts,
        };
        rows
    } else {
        Vec::new()
    };

    let mut custom = BTreeMap::new();
    custom.insert(
        50,
        TradeMarginTable {
            tiers: vec![TradeTierRow {
                lower_bound: 0,
                cap: None,
                maintenance_deduction: 0,
                max_leverage: inp.get("tier_max_lev").as_u64() as u8,
            }],
        },
    );

    let users = [
        PERP_USERS[inp.get("bid_user").as_u64() as usize],
        PERP_USERS[inp.get("ask_user").as_u64() as usize],
    ];
    let init_specs = [
        (
            users[0],
            inp.get("bid_szi").as_i64(),
            bid_iso,
            inp.get("bid_pos_raw").as_i64(),
            inp.get("bid_cash").as_i64(),
            inp.get("bid_lev").as_u64() as u32,
            bid_missing,
        ),
        (
            users[1],
            inp.get("ask_szi").as_i64(),
            ask_iso,
            inp.get("ask_pos_raw").as_i64(),
            inp.get("ask_cash").as_i64(),
            inp.get("ask_lev").as_u64() as u32,
            ask_missing,
        ),
    ];

    let mut accounts = BTreeMap::new();
    let mut open_orders = BTreeMap::new();
    let mut active_users = BTreeSet::new();
    let old_size = inp.get("old_size").as_i64();
    let old_lev = inp.get("old_leverage").as_u64() as u32;
    let aggregate = inp.get("aggregate").as_u64();

    for (i, &(who, szi, iso, pos_raw, cash, lev, missing)) in init_specs.iter().enumerate() {
        let mut positions = BTreeMap::new();
        if !missing {
            positions.insert(
                asset,
                PerpPosition {
                    is_isolated: iso,
                    leverage: lev,
                    raw_usd: pos_raw,
                    szi,
                    funding_a: 71 + i as i64,
                    funding_b: 81 + i as i64,
                    funding_c: 91 + i as i64,
                    entry_ntl: 101 + i as u64,
                    margin_table_id: 50,
                },
            );
            if szi != 0 {
                active_users.insert(who);
            }
        }
        accounts.insert(
            who,
            PerpUserAccount {
                cross_balance: cash,
                positions,
            },
        );
        let mut oo_assets = BTreeMap::new();
        oo_assets.insert(
            asset,
            OpenOrderAssetRow {
                mark_px: 48_000,
                side_values: [10_203_040, 4_000_123],
                side_quantities: [175, 80],
                size: old_size * (1 - 2 * i as i64),
                leverage: old_lev,
            },
        );
        open_orders.insert(
            who,
            OpenOrderUserLedger {
                assets: oo_assets,
                aggregate,
            },
        );
    }

    let mut absolute_sizes = BTreeMap::new();
    absolute_sizes.insert(asset, inp.get("init_abs_sizes").as_i64());
    let mut recent_oi = BTreeMap::new();
    recent_oi.insert(asset, inp.get("init_recent_oi").as_i64());

    let hip3_has_table = inp.get("hip3_has_table").as_i64() != 0;
    let mut ch = PerpClearinghouseState {
        dex_id: dex,
        is_main_dex: dex == 0,
        hip3_fee_scales: if hip3_has_table {
            Some(BTreeMap::new())
        } else {
            None
        },
        max_cross_leverage: inp.get("default_max_lev").as_u64() as u8,
        asset_metas,
        oracle_rows,
        margin_tables: TradeMarginTableStore { custom },
        accounts,
        open_orders,
        absolute_sizes,
        recent_oi,
        active_users,
        touched_users: BTreeSet::new(),
        fee_counter_a: inp.get("init_fee_pool").as_i64(),
        fee_counter_b: inp.get("init_zero_fee_vol").as_u64(),
    };

    // Extract recorded native #115 0x3c15ba0 fee quotes AND exact fee_scale inputs for both sides.
    let parse_quote = |q: &Json| -> (PerpFeeQuote, f64, bool) {
        let d = q.get("dist").as_arr();
        let ref_val = q.get("referral").as_u64();
        let bld_val = q.get("builder").as_u64();
        (
            PerpFeeQuote {
                debit: q.get("debit").as_u64(),
                rebate: q.get("rebate").as_u64(),
                trial: q.get("trial").as_u64(),
                referral: if ref_val > 0 { Some(ref_val) } else { None },
                builder: if bld_val > 0 { Some(bld_val) } else { None },
                distribution: [d[0].as_i64(), d[1].as_i64()],
            },
            q.get("fee_scale_multiplier").as_f64(),
            q.get("fee_scale_reduced").as_bool(),
        )
    };

    let fee_quotes_opt: [Option<(PerpFeeQuote, f64, bool)>; 2] =
        if exp.get("status").as_str() == "ok" {
            let sides = exp.get("sides").as_arr();
            [
                if sides[0].get("fee_quote").is_null() {
                    None
                } else {
                    Some(parse_quote(sides[0].get("fee_quote")))
                },
                if sides[1].get("fee_quote").is_null() {
                    None
                } else {
                    Some(parse_quote(sides[1].get("fee_quote")))
                },
            ]
        } else {
            let fqs = exp.get("fee_quotes").as_arr();
            [
                if fqs[0].is_null() {
                    None
                } else {
                    Some(parse_quote(&fqs[0]))
                },
                if fqs[1].is_null() {
                    None
                } else {
                    Some(parse_quote(&fqs[1]))
                },
            ]
        };

    let fill = PerpTradeFill {
        asset,
        price,
        lots,
        notional: price.wrapping_mul(lots),
        taker_side: if inp.get("taker_side").as_i64() == 0 {
            TradeSide::Bid
        } else {
            TradeSide::Ask
        },
        users,
        mode: inp.get("mode").as_u64() as u8,
    };

    let got = apply_perp_trade(&mut ch, &fill, |q_in| {
        let (quote, want_mult, want_reduced) = fee_quotes_opt[q_in.side.index()]
            .unwrap_or_else(|| panic!("{name}: unexpected fee quote request for {:?}", q_in.side));
        assert_eq!(
            q_in.fee_scale_multiplier.to_bits(),
            want_mult.to_bits(),
            "{name} side {:?}: fee_scale_multiplier mismatch (got {}, want {})",
            q_in.side,
            q_in.fee_scale_multiplier,
            want_mult
        );
        assert_eq!(
            q_in.fee_scale_reduced, want_reduced,
            "{name} side {:?}: fee_scale_reduced mismatch",
            q_in.side
        );
        quote
    });

    match exp.get("status").as_str() {
        "ok" => {
            let outcome = got.unwrap_or_else(|e| panic!("{name}: expected ok, got {e:?}"));
            assert_eq!(ch.fee_counter_a, exp.get("fee_pool").as_i64(), "{name}: fee_pool");
            assert_eq!(
                ch.fee_counter_b,
                exp.get("zero_fee_volume").as_u64(),
                "{name}: zero_fee_volume"
            );
            assert_eq!(
                ch.absolute_sizes[&asset],
                exp.get("abs_sizes").as_i64(),
                "{name}: abs_sizes"
            );
            assert_eq!(
                ch.recent_oi[&asset],
                exp.get("recent_oi").as_i64(),
                "{name}: recent_oi"
            );
            let want_dist = exp.get("dist").as_arr();
            assert_eq!(
                outcome.distribution,
                [want_dist[0].as_i64(), want_dist[1].as_i64()],
                "{name}: distribution"
            );

            let want_sides = exp.get("sides").as_arr();
            for (i, ws) in want_sides.iter().enumerate() {
                let who = users[i];
                let acc = &ch.accounts[&who];
                let pos = &acc.positions[&asset];
                let oo = &ch.open_orders[&who];
                let oo_row = &oo.assets[&asset];

                assert_eq!(acc.cross_balance, ws.get("cash").as_i64(), "{name} side {i}: cash");
                assert_eq!(
                    acc.nonzero_position_count() as u64,
                    ws.get("nonzero_count").as_u64(),
                    "{name} side {i}: nonzero_count"
                );
                assert_eq!(
                    ch.active_users.contains(&who),
                    ws.get("active").as_bool(),
                    "{name} side {i}: active"
                );
                assert_eq!(
                    ch.touched_users.contains(&who),
                    ws.get("touched").as_bool(),
                    "{name} side {i}: touched"
                );
                assert_eq!(
                    pos.is_isolated,
                    ws.get("is_isolated").as_bool(),
                    "{name} side {i}: is_isolated"
                );
                assert_eq!(
                    pos.leverage,
                    ws.get("leverage").as_u64() as u32,
                    "{name} side {i}: leverage"
                );
                if pos.is_isolated {
                    assert_eq!(
                        pos.raw_usd,
                        ws.get("pos_raw_usd").as_i64(),
                        "{name} side {i}: pos_raw_usd"
                    );
                }
                assert_eq!(pos.szi, ws.get("szi").as_i64(), "{name} side {i}: szi");
                assert_eq!(
                    pos.funding_a as u64,
                    ws.get("entry_ntl").as_u64(),
                    "{name} side {i}: pos+0x18 (funding_a / word18)"
                );
                assert_eq!(
                    pos.funding_b,
                    ws.get("word20").as_i64(),
                    "{name} side {i}: pos+0x20 (funding_b / word20)"
                );
                assert_eq!(
                    pos.funding_c,
                    ws.get("word28").as_i64(),
                    "{name} side {i}: pos+0x28 (funding_c / word28)"
                );
                assert_eq!(
                    pos.margin_table_id,
                    ws.get("margin_table_id").as_u64() as u32,
                    "{name} side {i}: margin_table_id"
                );
                assert_eq!(
                    oo.aggregate,
                    ws.get("oo_aggregate").as_u64(),
                    "{name} side {i}: oo_aggregate"
                );
                assert_eq!(
                    oo_row.size,
                    ws.get("oo_pos_szi").as_i64(),
                    "{name} side {i}: oo_pos_szi"
                );
                assert_eq!(
                    oo_row.leverage,
                    ws.get("oo_pos_lev").as_u64() as u32,
                    "{name} side {i}: oo_pos_lev"
                );
            }
        }
        "panic" => {
            let loc = exp.get("location").as_str();
            match loc {
                "l1/src/clearinghouse/oracle/oracle.rs:433:18" => {
                    assert!(
                        matches!(got, Err(ClearinghouseFault::OracleIndexOutOfBounds { .. })),
                        "{name}: expected OracleIndexOutOfBounds, got {got:?}"
                    );
                }
                "l1/src/clearinghouse/position.rs:204:57" => {
                    assert_eq!(
                        got,
                        Err(ClearinghouseFault::InvalidMarkOrNotionalOverflow),
                        "{name}: expected InvalidMarkOrNotionalOverflow, got {got:?}"
                    );
                }
                "l1/src/clearinghouse/clearinghouse.rs:1537:109" => {
                    assert_eq!(
                        got,
                        Err(ClearinghouseFault::PositionApplyRejected),
                        "{name}: expected PositionApplyRejected, got {got:?}"
                    );
                }
                other => panic!("{name}: unexpected panic location {other}"),
            }
            // Verify pre-panic side-0 fee deduction side effect matches #115 byte-for-byte!
            assert_eq!(
                ch.accounts[&users[0]].cross_balance,
                exp.get("side0_cash_at_panic").as_i64(),
                "{name}: pre-panic side-0 cash mismatch"
            );
        }
        other => panic!("{name}: unexpected status {other}"),
    }
}

// ---------------------------------------------------------------------------
// 0x3c0c8b0 replay
// ---------------------------------------------------------------------------

fn replay_spot_apply_vector(rec: &Json) {
    let name = rec.get("name").as_str();
    let inp = rec.get("input");
    let exp = rec.get("output");

    let mut ch = SpotClearinghouse::new();
    let decimals = inp.get("decimals").as_u64() as u8;
    ch.tokens = vec![
        SpotTokenSpec {
            name: "USDC".to_string(),
            sz_decimals: 0,
            wei_decimals: 0,
        },
        SpotTokenSpec {
            name: "PURR".to_string(),
            sz_decimals: 0,
            wei_decimals: decimals,
        },
    ];

    let init_pool = inp.get("init_pool").as_u64();
    ch.token_fees_collected.insert(0, init_pool);
    ch.token_fees_collected.insert(1, init_pool);

    let missing_user = inp.get("missing_user").as_i64();
    let bid_quote = inp.get("bid_quote").as_u64();
    let ask_base = inp.get("ask_base").as_u64();
    let bid_hold = inp.get("bid_hold").as_u64();
    let ask_hold = inp.get("ask_hold").as_u64();
    let init_recipient = inp.get("init_recipient").as_u64();
    let start_other = inp.get("start_other").as_u64();

    for (i, &who) in SPOT_USERS.iter().enumerate() {
        if missing_user == (i as i64 + 1) {
            continue;
        }
        let mut bals = BTreeMap::new();
        for tok in 0..2 {
            let total = if i == tok {
                if i == 0 {
                    bid_quote
                } else {
                    ask_base
                }
            } else if i > 1 {
                init_recipient
            } else {
                start_other
            };
            let hold = if i == tok {
                if i == 0 {
                    bid_hold
                } else {
                    ask_hold
                }
            } else {
                0
            };
            bals.insert(
                tok,
                SpotBalance {
                    total,
                    hold,
                    entry_ntl: 59 + i as u64,
                },
            );
        }
        ch.user_states.insert(who, bals);
    }

    let mut quote_halted = BTreeSet::new();
    quote_halted.insert(0);
    if inp.get("quote_halted").as_i64() != 0 {
        quote_halted.insert(1);
    }

    let mut fee_exempt_tokens = BTreeSet::new();
    if inp.get("fixed_class2").as_i64() != 0 {
        fee_exempt_tokens.insert(1);
    }

    let mut deployer_shares = BTreeMap::new();
    let overlap = inp.get("overlap_recipient").as_i64() != 0;
    for (tok, key) in [(0usize, "quote_share_units"), (1usize, "base_share_units")] {
        let units = inp.get(key).as_i128();
        if units >= 0 {
            let recipient = if overlap {
                SPOT_USERS[1 - tok]
            } else {
                SPOT_USERS[2 + tok]
            };
            deployer_shares.insert(
                tok,
                SpotDeployerShare {
                    recipient,
                    units: units as u64,
                },
            );
        }
    }

    let mut state = SpotTradeState {
        clearinghouse: ch,
        pairs: vec![SpotPairMeta {
            base_token: 1,
            quote_token: 0,
        }],
        quote_halted,
        fee_exempt_tokens,
        deployer_shares,
        credited_tokens: BTreeSet::new(),
    };

    let fqs = exp.get("fee_quotes").as_arr();
    let mut call_idx = 0usize;
    let fill = SpotTradeFill {
        spot_asset: 0,
        price: inp.get("price").as_u64(),
        lots: inp.get("lots").as_u64(),
        taker_side: if inp.get("taker_side").as_i64() == 0 {
            TradeSide::Bid
        } else {
            TradeSide::Ask
        },
        users: [SPOT_USERS[0], SPOT_USERS[1]],
        mode: inp.get("mode").as_u64() as u8,
    };

    let outcome = apply_spot_trade(&mut state, &fill, |_q_in| {
        let q = &fqs[call_idx];
        call_idx += 1;
        SpotFeeQuote {
            debit: q.get("debit").as_u64(),
            rebate: q.get("rebate").as_u64(),
            referral: if q.get("referral").is_null() {
                None
            } else {
                Some(q.get("referral").as_u64())
            },
            builder: if q.get("builder").is_null() {
                None
            } else {
                Some(q.get("builder").as_u64())
            },
            trial: q.get("trial").as_u64(),
        }
    })
    .unwrap_or_else(|e| panic!("{name}: apply_spot_trade fault {e:?}"));

    let want_pools = exp.get("pools").as_arr();
    assert_eq!(
        state.clearinghouse.token_fees_collected.get(&0).copied().unwrap_or(0),
        want_pools[0].as_u64(),
        "{name}: quote fee pool"
    );
    assert_eq!(
        state.clearinghouse.token_fees_collected.get(&1).copied().unwrap_or(0),
        want_pools[1].as_u64(),
        "{name}: base fee pool"
    );

    let want_deficit_mask = exp.get("deficit_mask").as_u64();
    let got_deficit_mask = (u64::from(outcome.fee_deficits[1])) | (u64::from(outcome.fee_deficits[0]) << 1);
    assert_eq!(got_deficit_mask, want_deficit_mask, "{name}: deficit_mask");

    let mut got_credit_mask = 0u64;
    for (i, &who) in SPOT_USERS.iter().enumerate() {
        for tok in 0..2 {
            if state.credited_tokens.contains(&(who, tok)) {
                got_credit_mask |= 1 << (i * 2 + tok);
            }
        }
    }
    assert_eq!(
        got_credit_mask,
        exp.get("credit_mask").as_u64(),
        "{name}: credit_mask"
    );

    let want_users = exp.get("users").as_arr();
    for (i, wu) in want_users.iter().enumerate() {
        let who = SPOT_USERS[i];
        if wu.is_null() {
            assert!(!state.clearinghouse.user_states.contains_key(&who), "{name}: user {i} should stay absent");
            continue;
        }
        let bals = &state.clearinghouse.user_states[&who];
        for (tok, wt) in wu.as_arr().iter().enumerate() {
            let pair = wt.as_arr();
            let b = bals.get(&tok).copied().unwrap_or_default();
            assert_eq!(b.total, pair[0].as_u64(), "{name}: user {i} tok {tok} total");
            assert_eq!(b.hold, pair[1].as_u64(), "{name}: user {i} tok {tok} hold");
            assert_eq!(b.entry_ntl, 59 + i as u64, "{name}: user {i} tok {tok} entry_ntl preserved");
        }
    }
}

#[test]
fn replay_all_node115_vectors_byte_for_byte() {
    let vectors = load_vectors();
    assert_eq!(vectors.len(), 113, "expected all 113 emulated #115 vectors");
    let mut counts = (0usize, 0usize, 0usize);
    for rec in &vectors {
        match rec.get("target").as_str() {
            "0x447fe90" => {
                replay_limit_vector(rec);
                counts.0 += 1;
            }
            "0x44859a0" => {
                replay_perp_apply_vector(rec);
                counts.1 += 1;
            }
            "0x3c0c8b0" => {
                replay_spot_apply_vector(rec);
                counts.2 += 1;
            }
            other => panic!("unknown target {other}"),
        }
    }
    assert_eq!(counts, (51, 35, 27));
}

#[test]
fn available_margin_rejects_cross_position_when_isolated_requested() {
    // Mirrors #115 0x3beb700 (`cmpb $0x0, 0x58(%rsp); je 3beb949`, Location 0x6476570
    // `l1/src/clearinghouse/user_state.rs:89:60`).
    let mut positions = BTreeMap::new();
    positions.insert(
        0u64,
        PerpPosition {
            is_isolated: false,
            leverage: 10,
            raw_usd: 500_000,
            szi: 10,
            funding_a: 0,
            funding_b: 0,
            funding_c: 0,
            entry_ntl: 0,
            margin_table_id: 50,
        },
    );
    let mut custom = BTreeMap::new();
    custom.insert(
        50,
        TradeMarginTable {
            tiers: vec![TradeTierRow {
                lower_bound: 0,
                cap: None,
                maintenance_deduction: 0,
                max_leverage: 25,
            }],
        },
    );
    let mut accounts = BTreeMap::new();
    accounts.insert(
        STD_USER,
        PerpUserAccount {
            cross_balance: 500_000,
            positions,
        },
    );
    let ch = PerpClearinghouseState {
        dex_id: 0,
        is_main_dex: true,
        hip3_fee_scales: None,
        max_cross_leverage: 5,
        asset_metas: vec![PerpAssetMeta {
            margin_table_id: 50,
            only_isolated: false,
        }],
        oracle_rows: vec![OraclePriceRow::with_mark(50_000)],
        margin_tables: TradeMarginTableStore { custom },
        accounts,
        open_orders: BTreeMap::new(),
        absolute_sizes: BTreeMap::new(),
        recent_oi: BTreeMap::new(),
        active_users: BTreeSet::new(),
        touched_users: BTreeSet::new(),
        fee_counter_a: 0,
        fee_counter_b: 0,
    };
    let mut diags = Vec::new();
    assert_eq!(
        ch.available_margin(
            ch.accounts.get(&STD_USER),
            true,
            0,
            MarginRequirement::Initial,
            &mut diags,
        ),
        Err(ClearinghouseFault::ExpectedIsolatedPosition)
    );
    assert!(ch
        .available_margin(
            ch.accounts.get(&STD_USER),
            false,
            0,
            MarginRequirement::Initial,
            &mut diags,
        )
        .is_ok());
}

#[test]
fn spot_record_side_fill_matches_node115_polarity() {
    // Verify #115 0x3d4e560 polarity directly:
    // - Bid (is_ask = false): credit scales by mul_scale / div_scale into base_credit,
    //   debit adds directly to quote_debit, splits add to base_debit.
    // - Ask (is_ask = true): credit adds directly to quote_credit,
    //   debit scales by mul_scale / div_scale into base_debit, splits add to quote_debit.
    let mut acc = SpotFillDeltaAccumulator::default();
    let bid_out = acc
        .record_side_fill(&SpotSideFillInput {
            is_ask: false,
            credit_raw: 225,
            debit_raw: 50,
            mul_scale: 1_000,
            div_scale: 50_000,
            referral_fee: Some(3),
            builder_fee: Some(5),
            trial_fee: 7,
        })
        .expect("bid record_side_fill");
    assert!(bid_out.credited && bid_out.debited);
    assert_eq!(bid_out.credit_delta, 4); // floor(225 * 1000 / 50000) = 4
    assert_eq!(bid_out.debit_delta, 50);
    assert_eq!(acc.base_credit, 4);
    assert_eq!(acc.quote_credit, 0);
    assert_eq!(acc.base_debit, 15); // 3 + 5 + 7
    assert_eq!(acc.quote_debit, 50);

    let ask_out = acc
        .record_side_fill(&SpotSideFillInput {
            is_ask: true,
            credit_raw: 100,
            debit_raw: 500,
            mul_scale: 1_000,
            div_scale: 50_000,
            referral_fee: Some(2),
            builder_fee: None,
            trial_fee: 4,
        })
        .expect("ask record_side_fill");
    assert!(ask_out.credited && ask_out.debited);
    assert_eq!(ask_out.credit_delta, 100);
    assert_eq!(ask_out.debit_delta, 10); // floor(500 * 1000 / 50000) = 10
    assert_eq!(acc.quote_credit, 100);
    assert_eq!(acc.base_debit, 25); // 15 + 10
    assert_eq!(acc.quote_debit, 56); // 50 + 2 + 4
}
