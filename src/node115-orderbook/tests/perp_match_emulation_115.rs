//! End-to-end differential integration tests cross-checking `node115_orderbook::Book::insert_order`
//! against all 18 live-emulated Linux x86-64 node #115 (`0x5901dd0`) perp matching scenarios
//! (100 operations) produced by
//! `research/work-items/RE-006-i3915-perp-match-emulation-115/emulate.py` via `tools/x86_115.py`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

use node115_assets::pdi::Side;
use node115_assets::qtys::{OverflowKind, OverflowSink, Px, Sz, Szi};
use node115_mid_market_order_builder::tick_size_with_cap;
use node115_orderbook::slab::OrderBuilder;
use node115_orderbook::{
    Book, BookKind, BookRiskOracle, InsertError, InsertOrderRequest, MAX_ORDER_CAP,
    MIN_ORDER_NOTIONAL_THRESHOLD, OrderStatus, RestingCancelReason,
};
use node115_tif_name_codec::Tif;

type UserAddress = [u8; 20];

const VECTORS_JSONL: &str = include_str!(
    "../../../research/work-items/RE-006-i3915-perp-match-emulation-115/vectors.jsonl"
);

const DEFAULT_TS_MS: u64 = 1_735_689_625_000;
const MARK_PX: u64 = 50_000;

#[derive(Default)]
struct PanicOverflowSink {
    events: usize,
}

impl OverflowSink for PanicOverflowSink {
    fn report(&mut self, kind: OverflowKind) {
        self.events += 1;
        panic!("unexpected arithmetic overflow during replay: {kind:?}");
    }
}

fn user_addr(name: &str) -> UserAddress {
    match name {
        "A" => [0x91; 20],
        "B" => [0x23; 20],
        "C" => [0x57; 20],
        "D" => [0x42; 20],
        "E" => [0x69; 20],
        "P" => parse_hex_20("010461c14e146ac35fe42271bdc1134ee31c703a"),
        "Q" => parse_hex_20("31ca8395cf837de08b24da3f660e77761dfb974b"),
        other => panic!("unknown test user label: {other}"),
    }
}

fn user_label(addr: &UserAddress) -> &'static str {
    if *addr == user_addr("A") {
        "A"
    } else if *addr == user_addr("B") {
        "B"
    } else if *addr == user_addr("C") {
        "C"
    } else if *addr == user_addr("D") {
        "D"
    } else if *addr == user_addr("E") {
        "E"
    } else if *addr == user_addr("P") {
        "P"
    } else if *addr == user_addr("Q") {
        "Q"
    } else {
        panic!("unexpected user address in book snapshot: {addr:02x?}")
    }
}

fn parse_hex_bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd hex length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn parse_hex_20(hex: &str) -> [u8; 20] {
    parse_hex_bytes(hex).try_into().expect("20-byte address")
}

fn parse_hex_16(hex: &str) -> [u8; 16] {
    parse_hex_bytes(hex).try_into().expect("16-byte cloid")
}

fn decode_side(raw: u64) -> Side {
    match raw {
        0 => Side::Bid,
        1 => Side::Ask,
        other => panic!("invalid side discriminant: {other}"),
    }
}

fn decode_tif(raw: u64) -> Tif {
    match raw {
        0 => Tif::Alo,
        1 => Tif::Ioc,
        2 => Tif::Gtc,
        3 => Tif::FrontendMarket,
        4 => Tif::LiquidationMarket,
        other => panic!("invalid TIF discriminant: {other}"),
    }
}

fn encode_tif(tif: Tif) -> u64 {
    match tif {
        Tif::Alo => 0,
        Tif::Ioc => 1,
        Tif::Gtc => 2,
        Tif::FrontendMarket => 3,
        Tif::LiquidationMarket => 4,
    }
}

// ---------------------------------------------------------------------------
// Minimal strict JSON parser (zero external crate dependencies)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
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

    fn as_bool(&self) -> bool {
        match self {
            JsonVal::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            JsonVal::Uint(v) => *v,
            JsonVal::Int(v) if *v >= 0 => *v as u64,
            other => panic!("expected non-negative JSON integer, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            JsonVal::Int(v) => *v,
            JsonVal::Uint(v) => i64::try_from(*v).expect("u64 fits in i64"),
            other => panic!("expected signed JSON integer, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }

    fn as_opt_str(&self) -> Option<&str> {
        match self {
            JsonVal::Null => None,
            JsonVal::Str(s) => Some(s),
            other => panic!("expected null or string, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> JsonVal {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing JSON bytes at {}", p.pos);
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

    fn parse_value(&mut self) -> JsonVal {
        self.skip_ws();
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => JsonVal::Str(self.parse_string()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                JsonVal::Null
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => panic!("unexpected JSON byte {other:#x} at {}", self.pos),
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.skip_ws();
            assert_eq!(self.peek(), b':');
            self.pos += 1;
            let val = self.parse_value();
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or '}}', got {other:#x}"),
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_arr(&mut self) -> JsonVal {
        self.pos += 1;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return JsonVal::Arr(out);
        }
        loop {
            out.push(self.parse_value());
            self.skip_ws();
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected ',' or ']', got {other:#x}"),
            }
        }
        JsonVal::Arr(out)
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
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
                    other => panic!("unsupported JSON escape: {other:#x}"),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated JSON string")
    }

    fn parse_num(&mut self) -> JsonVal {
        let start = self.pos;
        let neg = self.peek() == b'-';
        if neg {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii digits");
        if neg {
            JsonVal::Int(s.parse::<i64>().expect("valid i64"))
        } else {
            JsonVal::Uint(s.parse::<u64>().expect("valid u64"))
        }
    }
}

// ---------------------------------------------------------------------------
// Oracle replaying exact #115 positions and observed 0x447fe90 max_trade_sz
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ObservedCap {
    user: UserAddress,
    side: Side,
    px: Px,
    max_sz: Sz,
}

#[derive(Default)]
struct ReplayRiskOracle {
    positions: BTreeMap<UserAddress, i64>,
    caps: RefCell<VecDeque<ObservedCap>>,
}

impl ReplayRiskOracle {
    fn load_caps(&self, raw_caps: &[JsonVal]) {
        let mut q = self.caps.borrow_mut();
        q.clear();
        for c in raw_caps {
            q.push_back(ObservedCap {
                user: user_addr(c.get("user").as_str()),
                side: decode_side(c.get("side").as_u64()),
                px: Px(c.get("px").as_u64()),
                max_sz: Sz(c.get("max_sz").as_u64()),
            });
        }
    }

    fn assert_caps_drained(&self, ctx: &str) {
        let remaining = self.caps.borrow().len();
        assert_eq!(
            remaining, 0,
            "{ctx}: Rust did not issue the exact same max_trade_sz queries as #115 (unconsumed={remaining})"
        );
    }

    fn position_map(&self) -> BTreeMap<&'static str, i64> {
        self.positions
            .iter()
            .filter(|&(_, &v)| v != 0)
            .map(|(u, &v)| (user_label(u), v))
            .collect()
    }
}

impl BookRiskOracle for ReplayRiskOracle {
    fn signed_position(&self, user: &UserAddress) -> Szi {
        Szi(*self.positions.get(user).unwrap_or(&0))
    }

    fn max_trade_sz(
        &self,
        user: &UserAddress,
        side: Side,
        px: Px,
        wanted: Sz,
        _builder: Option<&OrderBuilder>,
    ) -> Sz {
        let cap = self.caps.borrow_mut().pop_front().unwrap_or_else(|| {
            panic!(
                "Rust queried max_trade_sz for ({}, {side:?}, {}) but #115 had no matching 0x447fe90 call",
                user_label(user),
                px.raw()
            )
        });
        assert_eq!(cap.user, *user, "max_trade_sz user order mismatch vs #115");
        assert_eq!(cap.side, side, "max_trade_sz side mismatch vs #115");
        assert_eq!(cap.px, px, "max_trade_sz px mismatch vs #115");
        Sz(cap.max_sz.raw().min(wanted.raw()))
    }

    fn on_fill(
        &mut self,
        taker: &UserAddress,
        maker: &UserAddress,
        taker_side: Side,
        _px: Px,
        sz: Sz,
    ) {
        let delta = i64::try_from(sz.raw()).expect("fill size fits i64");
        let (taker_delta, maker_delta) = match taker_side {
            Side::Bid => (delta, -delta),
            Side::Ask => (-delta, delta),
        };
        *self.positions.entry(*taker).or_insert(0) += taker_delta;
        *self.positions.entry(*maker).or_insert(0) += maker_delta;
    }
}

fn assert_book_parity(book: &Book, oracle: &ReplayRiskOracle, row: &JsonVal, ctx: &str) {
    book.assert_not_crossed();
    let expected_book = row.get("book");
    assert_eq!(
        book.last_trade_px().map_or(0, |p| p.raw()),
        expected_book.get("last_trade_px").as_u64(),
        "{ctx}: last_trade_px mismatch"
    );
    assert_eq!(
        book.total_sz().raw(),
        expected_book.get("total_sz").as_u64(),
        "{ctx}: total_sz mismatch"
    );

    // Compare every resting level and FIFO queue in exact order (bids then asks).
    let actual_orders = book.open_orders();
    let mut expected_flat = Vec::new();
    let mut expected_levels_l2 = Vec::new();
    for lvl in expected_book.get("levels").as_arr() {
        let side = decode_side(lvl.get("side").as_u64());
        let px = lvl.get("px").as_u64();
        let lvl_sz = lvl.get("total_sz").as_u64();
        let orders = lvl.get("orders").as_arr();
        expected_levels_l2.push((side, px, lvl_sz, orders.len() as u64));
        for o in orders {
            expected_flat.push((
                side,
                px,
                o.get("oid").as_u64(),
                user_addr(o.get("user").as_str()),
                o.get("sz").as_u64(),
                o.get("orig_sz").as_u64(),
                o.get("reduce_only").as_bool(),
                o.get("tif").as_u64(),
                o.get("unspecified").as_bool(),
                o.get("cloid").as_opt_str().map(parse_hex_16),
            ));
        }
    }

    let mut actual_levels_l2 = Vec::new();
    for l in book.l2_levels(Side::Bid, usize::MAX) {
        actual_levels_l2.push((Side::Bid, l.px.raw(), l.sz.raw(), l.n_orders));
    }
    for l in book.l2_levels(Side::Ask, usize::MAX) {
        actual_levels_l2.push((Side::Ask, l.px.raw(), l.sz.raw(), l.n_orders));
    }
    assert_eq!(actual_levels_l2, expected_levels_l2, "{ctx}: L2 levels mismatch");

    let actual_flat: Vec<_> = actual_orders
        .iter()
        .map(|o| {
            let (tif, unspecified) = book.order_terms(o.oid).expect("live resting order terms");
            (
                o.side,
                o.limit_px.raw(),
                o.oid,
                o.user,
                o.sz.raw(),
                o.orig_sz.raw(),
                o.reduce_only,
                encode_tif(tif),
                unspecified,
                o.cloid,
            )
        })
        .collect();
    assert_eq!(actual_flat, expected_flat, "{ctx}: FIFO resting orders mismatch");

    // Compare cloid tracker entries.
    let expected_cloids: BTreeMap<(UserAddress, [u8; 16]), u64> = expected_book
        .get("cloids")
        .as_arr()
        .iter()
        .map(|c| {
            (
                (
                    user_addr(c.get("user").as_str()),
                    parse_hex_16(c.get("cloid").as_str()),
                ),
                c.get("oid").as_u64(),
            )
        })
        .collect();
    assert_eq!(book.cloid_entries(), expected_cloids, "{ctx}: cloid tracker mismatch");

    // Compare per-user reduce-only FIFO queues.
    let expected_ro: BTreeMap<&str, Vec<u64>> = expected_book
        .get("reduce_only_queues")
        .as_obj()
        .iter()
        .map(|(u, arr)| (u.as_str(), arr.as_arr().iter().map(JsonVal::as_u64).collect()))
        .collect();
    for u_name in ["A", "B", "C", "D", "E", "P", "Q"] {
        let got = book.reduce_only_order_ids(&user_addr(u_name));
        let want = expected_ro.get(u_name).cloned().unwrap_or_default();
        assert_eq!(got, want, "{ctx}: reduce_only_queues mismatch for user {u_name}");
    }

    // Compare signed positions.
    let expected_pos: BTreeMap<&str, i64> = row
        .get("positions")
        .as_obj()
        .iter()
        .map(|(u, v)| (u.as_str(), v.as_i64()))
        .collect();
    assert_eq!(oracle.position_map(), expected_pos, "{ctx}: positions mismatch");
}

fn run_replay(jsonl: &str) -> (usize, usize) {
    let mut grouped: Vec<(String, Vec<JsonVal>)> = Vec::new();
    for line in jsonl.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row = JsonParser::parse(line);
        let name = row.get("scenario").as_str().to_string();
        if let Some(last) = grouped.last_mut()
            && last.0 == name
        {
            last.1.push(row);
        } else {
            grouped.push((name, vec![row]));
        }
    }

    let mut total_ops = 0usize;
    for (scenario, rows) in &grouped {
        let mut book = Book::new_with_kind(BookKind::Perp);
        let mut oracle = ReplayRiskOracle::default();
        let mut sink = PanicOverflowSink::default();
        let mut next_oid: u64 = 100;

        for row in rows {
            total_ops += 1;
            let step = row.get("step").as_u64();
            let ctx = format!("{scenario}#{step}");
            let input = row.get("input");
            let op = input.get("op").as_str();
            let scope = input.get("scope").as_str();
            let reply = row.get("reply");

            if op == "cancel" {
                let user = user_addr(input.get("user").as_str());
                let oid = input.get("oid").as_u64();
                let rec = book
                    .cancel_order(&user, oid, &mut sink)
                    .unwrap_or_else(|e| panic!("{ctx}: cancel failed unexpectedly: {e:?}"));
                assert_eq!(rec.oid, oid, "{ctx}: cancelled oid mismatch");
                assert_eq!(reply.get("kind").as_str(), "cancel");
                assert_eq!(reply.get("code").as_u64(), 2);
                assert_book_parity(&book, &oracle, row, &ctx);
                next_oid = row.get("book").get("next_oid").as_u64();
                continue;
            }

            assert_eq!(op, "place", "{ctx}: unexpected op {op}");
            let user = user_addr(input.get("user").as_str());
            let side = decode_side(input.get("side").as_u64());
            let px = Px(input.get("px").as_u64());
            let lots = Sz(input.get("lots").as_u64());
            let tif = decode_tif(input.get("tif").as_u64());
            let reduce_only = input.get("reduce_only").as_bool();
            let cloid = input.get("cloid").as_opt_str().map(parse_hex_16);

            if scope == "exchange_pretrade" {
                verify_exchange_pretrade_step(
                    &mut book,
                    &mut oracle,
                    &mut sink,
                    &ctx,
                    next_oid,
                    user,
                    side,
                    px,
                    lots,
                    tif,
                    reduce_only,
                    cloid,
                    row,
                );
                assert_book_parity(&book, &oracle, row, &ctx);
                next_oid = row.get("book").get("next_oid").as_u64();
                continue;
            }

            assert_eq!(scope, "book", "{ctx}: unexpected scope {scope}");
            oracle.load_caps(row.get("max_caps").as_arr());
            let bbo_before = book.bbo();
            let req = InsertOrderRequest {
                oid: next_oid,
                user,
                side,
                limit_px: px,
                sz: lots,
                tif,
                reduce_only,
                timestamp: DEFAULT_TS_MS,
                cloid,
                builder: None,
            };
            let res = book.insert_order(req, &mut oracle, &mut sink);
            oracle.assert_caps_drained(&ctx);

            verify_insert_result(&book, res, bbo_before, next_oid, lots, tif, row, &ctx);
            assert_book_parity(&book, &oracle, row, &ctx);
            next_oid = row.get("book").get("next_oid").as_u64();
        }
    }
    (grouped.len(), total_ops)
}

#[allow(clippy::too_many_arguments)]
fn verify_exchange_pretrade_step(
    book: &mut Book,
    oracle: &mut ReplayRiskOracle,
    sink: &mut PanicOverflowSink,
    ctx: &str,
    next_oid: u64,
    user: UserAddress,
    side: Side,
    px: Px,
    lots: Sz,
    tif: Tif,
    reduce_only: bool,
    cloid: Option<[u8; 16]>,
    row: &JsonVal,
) {
    let reply = row.get("reply");
    if reduce_only {
        // Incoming reduce-only pretrade admission (`0x590263f..0x59027ef`, handled by Exchange
        // before calling `Book::insert_order`):
        // - Flat or same-side position -> err 5 (ReduceOnly)
        // - Opposite position with `lots == 0` -> resolved to `abs(pos)` with `unspecified = true`
        // - Opposite position with `lots > abs(pos)` -> clamped to `abs(pos)`
        let pos = oracle.signed_position(&user).raw();
        let valid_side = pos != 0 && (pos > 0) == (side == Side::Ask);
        if !valid_side {
            assert_eq!(reply.get("kind").as_str(), "err", "{ctx}: expected err 5");
            assert_eq!(reply.get("code").as_u64(), 5, "{ctx}: expected ReduceOnly err 5");
            return;
        }
        let abs_pos = pos.unsigned_abs();
        let unspecified = lots.is_zero();
        let admitted_sz = if unspecified {
            Sz(abs_pos)
        } else {
            Sz(lots.raw().min(abs_pos))
        };
        oracle.load_caps(row.get("max_caps").as_arr());
        let bbo_before = book.bbo();
        let res = book.insert_order(
            InsertOrderRequest {
                oid: next_oid,
                user,
                side,
                limit_px: px,
                sz: admitted_sz,
                tif,
                reduce_only: true,
                timestamp: DEFAULT_TS_MS,
                cloid,
                builder: None,
            },
            oracle,
            sink,
        );
        oracle.assert_caps_drained(ctx);
        if unspecified && matches!(res, Ok(ref o) if matches!(o.status, OrderStatus::Resting { .. }))
        {
            book.mark_size_unspecified(next_oid)
                .expect("rested full-close order must exist");
        }
        verify_insert_result(book, res, bbo_before, next_oid, admitted_sz, tif, row, ctx);
        return;
    }

    // Non-reduce-only exchange pretrade checks inside `0x5901dd0`:
    assert_eq!(reply.get("kind").as_str(), "err", "{ctx}: expected pretrade err");
    match reply.get("code").as_u64() {
        0 => {
            // Bad tick (`0x5a01110`): `sz_decimals = 2` -> cap `10^(6-2) = 10_000`;
            // `tick_size_with_cap(500001, 10_000)` is 10 -> not divisible.
            let div = tick_size_with_cap(px.raw(), 10_u64.pow(6 - 2));
            assert_ne!(px.raw() % div, 0, "{ctx}: expected bad tick for px={}", px.raw());
        }
        1 => {
            // Min notional (`0x5902975`): `px * lots < MIN_ORDER_NOTIONAL_THRESHOLD` (`10_000_000`).
            let ntl = u128::from(px.raw()) * u128::from(lots.raw());
            assert!(
                ntl < u128::from(MIN_ORDER_NOTIONAL_THRESHOLD),
                "{ctx}: expected notional {ntl} < {MIN_ORDER_NOTIONAL_THRESHOLD}"
            );
            assert_eq!(reply.get("min_ntl_bits").as_str(), "4024000000000000");
        }
        19 => {
            // Adverse price band (`0x4488e00`): empty opposite book, bid > mark * 1.8.
            assert_eq!(side, Side::Bid);
            assert!(px.raw() * 5 > MARK_PX * 9, "{ctx}: expected px > 1.8 * mark");
        }
        other => panic!("{ctx}: unexpected exchange_pretrade error code {other}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_insert_result(
    book: &Book,
    res: Result<node115_orderbook::InsertOutcome, InsertError>,
    bbo_before: (Option<Px>, Option<Px>),
    expected_oid: u64,
    admitted_sz: Sz,
    tif: Tif,
    row: &JsonVal,
    ctx: &str,
) {
    let reply = row.get("reply");
    match reply.get("kind").as_str() {
        "ok" => {
            let outcome = res.unwrap_or_else(|e| panic!("{ctx}: expected Ok, got Err({e:?})"));
            assert_eq!(reply.get("oid").as_u64(), expected_oid, "{ctx}: oid mismatch");

            // Verify every fill event verbatim.
            let expected_fills: Vec<_> = row
                .get("fills")
                .as_arr()
                .iter()
                .map(|f| {
                    let px = f.get("px").as_u64();
                    let sz = f.get("sz").as_u64();
                    assert_eq!(px * sz, f.get("ntl").as_u64(), "{ctx}: fill notional identity");
                    (
                        user_addr(f.get("taker").as_str()),
                        f.get("taker_oid").as_u64(),
                        user_addr(f.get("maker").as_str()),
                        f.get("maker_oid").as_u64(),
                        decode_side(f.get("taker_side").as_u64()),
                        Px(px),
                        Sz(sz),
                    )
                })
                .collect();
            let actual_fills: Vec<_> = outcome
                .fills
                .iter()
                .map(|f| {
                    (
                        f.taker,
                        f.taker_oid,
                        f.maker,
                        f.maker_oid,
                        f.taker_side,
                        f.px,
                        f.sz,
                    )
                })
                .collect();
            assert_eq!(actual_fills, expected_fills, "{ctx}: fills mismatch");

            // Verify resting cancellations (`status_code != 1` in `#115` events).
            let expected_cancels: Vec<(u64, RestingCancelReason)> = row
                .get("statuses")
                .as_arr()
                .iter()
                .filter_map(|s| {
                    let oid = s.get("oid").as_u64();
                    match s.get("status_code").as_u64() {
                        1 => None, // Filled
                        5 => Some((oid, RestingCancelReason::InsufficientMargin)),
                        9 => Some((oid, RestingCancelReason::SelfTrade)),
                        10 => Some((oid, RestingCancelReason::ReduceOnly)),
                        other => panic!("{ctx}: unexpected status_code {other}"),
                    }
                })
                .collect();
            assert_eq!(
                outcome.cancelled_resting, expected_cancels,
                "{ctx}: cancelled_resting mismatch"
            );

            // Verify OrderStatus against resting flag, total filled, and TIF.
            let filled_total: u64 = outcome.fills.iter().map(|f| f.sz.raw()).sum();
            let resting = reply.get("resting").as_bool();
            if resting {
                let live_sz = book
                    .get_order(expected_oid)
                    .expect("resting order must be in book")
                    .sz;
                assert_eq!(
                    outcome.status,
                    OrderStatus::Resting {
                        oid: expected_oid,
                        remaining: live_sz,
                    },
                    "{ctx}: expected Resting status"
                );
            } else if filled_total == admitted_sz.raw() {
                assert_eq!(outcome.status, OrderStatus::Filled, "{ctx}: expected Filled");
            } else {
                let is_ioc = matches!(
                    tif,
                    Tif::Ioc | Tif::FrontendMarket | Tif::LiquidationMarket
                );
                let expected_rem = Sz(admitted_sz.raw() - filled_total);
                if is_ioc {
                    assert!(
                        matches!(
                            outcome.status,
                            OrderStatus::IocRemainderCancelled { filled, cancelled }
                            | OrderStatus::TakerLimit { filled, cancelled }
                            if filled == Sz(filled_total) && cancelled == expected_rem
                        ),
                        "{ctx}: unexpected IOC non-resting status {:?}",
                        outcome.status
                    );
                } else {
                    assert_eq!(
                        outcome.status,
                        OrderStatus::TakerLimit {
                            filled: Sz(filled_total),
                            cancelled: expected_rem,
                        },
                        "{ctx}: expected TakerLimit status"
                    );
                }
            }
        }
        "err" => {
            let err = res.expect_err(&format!("{ctx}: expected Err"));
            match reply.get("code").as_u64() {
                0 => assert_eq!(err, InsertError::ExceedsMaxCap, "{ctx}: expected ExceedsMaxCap"),
                3 => assert_eq!(err, InsertError::TakerLimit, "{ctx}: expected TakerLimit"),
                6 => {
                    assert_eq!(
                        err,
                        InsertError::BadAloPx { bbo: bbo_before },
                        "{ctx}: expected BadAloPx with exact BBO"
                    );
                    // Cross-check #115's returned IEEE-754 f64 BBO payload (`[R+16], [R+24]`,
                    // scaled by `10^(6 - sz_decimals) = 10_000.0`, `0.0` when side is empty).
                    let bbo_bits = reply.get("bbo_bits").as_arr();
                    assert_eq!(bbo_bits.len(), 2, "{ctx}: expected 2 BBO f64 words");
                    let fmt_bbo_bits = |opt: Option<Px>| {
                        let scaled = opt.map_or(0.0_f64, |p| (p.raw() as f64) / 10_000.0_f64);
                        format!("{:016x}", scaled.to_bits())
                    };
                    assert_eq!(
                        bbo_bits[0].as_str(),
                        fmt_bbo_bits(bbo_before.0),
                        "{ctx}: BadAloPx best_bid f64 bits mismatch vs #115"
                    );
                    assert_eq!(
                        bbo_bits[1].as_str(),
                        fmt_bbo_bits(bbo_before.1),
                        "{ctx}: BadAloPx best_ask f64 bits mismatch vs #115"
                    );
                }
                8 => assert_eq!(err, InsertError::IocCancel, "{ctx}: expected IocCancel"),
                other => panic!("{ctx}: unexpected book-scope error code {other}"),
            }
        }
        other => panic!("{ctx}: unexpected reply kind {other}"),
    }
}

#[test]
fn matches_all_18_emulated_node115_perp_match_scenarios() {
    let (n_scenarios, n_ops) = run_replay(VECTORS_JSONL);
    assert_eq!(n_scenarios, 18, "expected 18 emulated #115 scenarios");
    assert_eq!(n_ops, 100, "expected 100 emulated #115 operations");
}

#[test]
fn bug1_post_sweep_ioc_zero_fill_returns_ioc_cancel_with_unlinked_makers() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut oracle = ReplayRiskOracle::default();
    let mut sink = PanicOverflowSink::default();

    // A rests Ask 500 @ 50000.
    book.insert_order(
        InsertOrderRequest {
            oid: 100,
            user: user_addr("A"),
            side: Side::Ask,
            limit_px: Px(50_000),
            sz: Sz(500),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: DEFAULT_TS_MS,
            cloid: None,
            builder: None,
        },
        &mut oracle,
        &mut sink,
    )
    .unwrap();

    // A sends crossing IOC Bid 800 @ 50000: sweeps own Ask (self-trade), 0 fills -> Err(IocCancel).
    let err = book
        .insert_order(
            InsertOrderRequest {
                oid: 101,
                user: user_addr("A"),
                side: Side::Bid,
                limit_px: Px(50_000),
                sz: Sz(800),
                tif: Tif::Ioc,
                reduce_only: false,
                timestamp: DEFAULT_TS_MS,
                cloid: None,
                builder: None,
            },
            &mut oracle,
            &mut sink,
        )
        .expect_err("post-sweep IOC with zero fills must return Err(IocCancel)");
    assert_eq!(err, InsertError::IocCancel);
    assert_eq!(book.total_open_orders(), 0, "self-traded maker must remain unlinked");
}

#[test]
fn bug2_post_fill_reconcile_cancels_and_trims_reduce_only_queue() {
    let mut book = Book::new_with_kind(BookKind::Perp);
    let mut oracle = ReplayRiskOracle::default();
    let mut sink = PanicOverflowSink::default();

    // Give B long +600 and two FIFO reduce-only Asks (300 @ 51000, 300 @ 52000) plus non-RO Ask 400 @ 50000.
    oracle.positions.insert(user_addr("B"), 600);
    for (oid, px, sz, ro) in [
        (102, 51_000, 300, true),
        (103, 52_000, 300, true),
        (104, 50_000, 400, false),
    ] {
        book.insert_order(
            InsertOrderRequest {
                oid,
                user: user_addr("B"),
                side: Side::Ask,
                limit_px: Px(px),
                sz: Sz(sz),
                tif: Tif::Gtc,
                reduce_only: ro,
                timestamp: DEFAULT_TS_MS,
                cloid: None,
                builder: None,
            },
            &mut oracle,
            &mut sink,
        )
        .unwrap();
    }

    // C buys 400 @ 50000 from B -> B drops from +600 to +200 -> 102 cancelled, 103 trimmed to 200.
    oracle.caps.borrow_mut().push_back(ObservedCap {
        user: user_addr("B"),
        side: Side::Ask,
        px: Px(50_000),
        max_sz: Sz(MAX_ORDER_CAP),
    });
    oracle.caps.borrow_mut().push_back(ObservedCap {
        user: user_addr("C"),
        side: Side::Bid,
        px: Px(50_000),
        max_sz: Sz(MAX_ORDER_CAP),
    });
    let outcome = book
        .insert_order(
            InsertOrderRequest {
                oid: 105,
                user: user_addr("C"),
                side: Side::Bid,
                limit_px: Px(50_000),
                sz: Sz(400),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: DEFAULT_TS_MS,
                cloid: None,
                builder: None,
            },
            &mut oracle,
            &mut sink,
        )
        .unwrap();

    assert_eq!(outcome.status, OrderStatus::Filled);
    assert_eq!(
        outcome.cancelled_resting,
        vec![(102, RestingCancelReason::ReduceOnly)]
    );
    assert!(book.get_order(102).is_none());
    assert_eq!(book.get_order(103).expect("103 survives").sz, Sz(200));
    assert_eq!(book.reduce_only_order_ids(&user_addr("B")), vec![103]);
}

#[test]
fn vector_tampering_control_rejects_mutated_vector() {
    let tampered = VECTORS_JSONL.replacen("\"sz\":500", "\"sz\":499", 1);
    assert_ne!(tampered, VECTORS_JSONL);
    let caught = std::panic::catch_unwind(|| run_replay(&tampered));
    assert!(caught.is_err(), "tampered vector fixture must fail differential replay");
}
