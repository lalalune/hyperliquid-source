//! Differential cross-check of Linux node #115 perpetual order batch handler
//! `0x5561980` (plus interleaved `0x555d440` modify and `0x58e0280` cancel)
//! against `src/exchange`.
//!
//! Vectors are generated offline by interpreting pinned `#115` ELF bytes in
//! `research/work-items/RE-008-i3919-order-batch-emulation-115/verify.py`.

#![forbid(unsafe_code)]

use exchange::{
    action_dispatch::{
        account_preparation::{Book, Dex, Direction, Risk},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        checks::{Market, TradingState},
        order_batch::Batch,
        selection::{Admission, DispatchError, HandlerContext, SelectorState},
        vault::FeeRoutes,
    },
    action_wire::{delay::DelayConfig, user::orders::Grouping},
    assets::{
        NoopOverflowSink, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, SpotTokenMeta, Token,
    },
    builder_fees::OrderAccounts,
    clearinghouse::margin_user_state::MarginTier,
    clock::ExchangeTime,
    dex_registry::{registry, schema::DexMetadata},
    fees::PRIVILEGED_OPEN_ORDER_ADDRESSES,
    orchestrator::{Exchange, PerpDexClearinghouse},
    orderbook::Tpsl,
    perp_batch::{PerpBatchError, PerpOrderReply},
    perp_fill_priority::PerpBatchContext,
    perp_match_entry::MatchBands,
    perp_modify::{ModifyRemovalEvent, ModifyTarget, PerpModifyError},
    perp_pretrade::PerpPretrade,
    perp_remainder::PerpExecutionContext,
    perp_stored_status::PerpTriggerRule,
    perp_trade_limits::TradeTier,
    trading::{OrderContext, OrderError, OrderRisk},
    vaults::deposit::PROTECTED_VAULT_SET_A,
    Address,
};
use std::collections::{BTreeMap, BTreeSet};

const VECTORS_JSONL: &str =
    include_str!("../../../research/work-items/RE-008-i3919-order-batch-emulation-115/vectors.jsonl");
const ASSET: PerpAsset = PerpAsset(0);
const EPOCH_DAY: u32 = 0xF6401A;
const LIMIT_TAG: u64 = 1 << 63;

// ---------------------------------------------------------------------------
// Zero-dependency JSON parser for vectors.jsonl (keeps Cargo.toml untouched).
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn parse(input: &str) -> Result<Self, String> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at {}", p.pos));
        }
        Ok(val)
    }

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

    fn as_i64(&self) -> i64 {
        match self {
            Json::Int(n) => *n,
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        let v = self.as_i64();
        assert!(v >= 0, "expected nonnegative int, got {v}");
        v as u64
    }

    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &Json {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?} in {self:?}"))
    }

    fn opt(&self, key: &str) -> Option<&Json> {
        self.as_obj().get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn eat(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "expected {:?} at {}, got {other:?}",
                expected as char, self.pos
            )),
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(Json::Str),
            Some(b't') => self.parse_lit(b"true", Json::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", Json::Bool(false)),
            Some(b'n') => self.parse_lit(b"null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], out: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_int(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        s.parse::<i64>()
            .map(Json::Int)
            .map_err(|e| format!("bad int {s:?}: {e}"))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "truncated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => return Err(format!("unsupported escape \\{}", other as char)),
                }
            } else {
                out.push(b as char);
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_arr(&mut self) -> Result<Json, String> {
        self.eat(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            out.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(out));
                }
                other => return Err(format!("expected ',' or ']' at {}, got {other:?}", self.pos)),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<Json, String> {
        self.eat(b'{')?;
        self.skip_ws();
        let mut out = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.eat(b':')?;
            let v = self.parse_value()?;
            out.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(out));
                }
                other => return Err(format!("expected ',' or '}}' at {}, got {other:?}", self.pos)),
            }
        }
    }
}

fn json_obj(pairs: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    Json::Obj(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn json_opt_u64(v: Option<u64>) -> Json {
    match v {
        Some(n) => Json::Int(n as i64),
        None => Json::Null,
    }
}

fn json_opt_str(v: Option<String>) -> Json {
    match v {
        Some(s) => Json::Str(s),
        None => Json::Null,
    }
}

// ---------------------------------------------------------------------------
// World harness matching OrderBatchWorld in verify.py
// ---------------------------------------------------------------------------

fn user_addr(name: &str) -> Address {
    match name {
        "A" => [0x91; 20],
        "B" => [0x23; 20],
        "C" => [0x57; 20],
        "P" => PRIVILEGED_OPEN_ORDER_ADDRESSES[0],
        "V" => PROTECTED_VAULT_SET_A[0],
        "FF" => [0xFF; 20],
        "FEE" => [0xFE; 20],
        other => panic!("unknown user name {other:?}"),
    }
}

fn user_name(addr: &Address) -> String {
    for n in ["A", "B", "C", "P", "V", "FF", "FEE"] {
        if user_addr(n) == *addr {
            return n.to_string();
        }
    }
    hex_bytes(addr)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn parse_cloid(s: &str) -> [u8; 16] {
    assert_eq!(s.len(), 32);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn encode_row(spec: &Json) -> [u8; 56] {
    let mut b = [0u8; 56];
    let kind = spec.get("kind").as_str();
    if kind == "sentinel" {
        b[54] = 2;
        return b;
    }
    match kind {
        "limit" => {
            b[0] = spec.get("tif").as_u64() as u8;
            b[9] = 2;
        }
        "trigger" => {
            let raw_tpx = spec
                .opt("raw_trigger_px")
                .map(Json::as_u64)
                .unwrap_or_else(|| spec.get("trigger_px").as_u64() * 10_000);
            b[0..8].copy_from_slice(&raw_tpx.to_le_bytes());
            b[8] = u8::from(spec.get("is_market").as_bool());
            b[9] = spec.get("trigger_kind").as_u64() as u8;
        }
        other => panic!("unknown row kind {other:?}"),
    }
    let raw_px = spec
        .opt("raw_px")
        .map(Json::as_u64)
        .unwrap_or_else(|| spec.get("px").as_u64() * 10_000);
    let raw_sz = spec
        .opt("raw_sz")
        .map(Json::as_u64)
        .unwrap_or_else(|| spec.get("lots").as_u64() * 1_000_000);
    b[16..24].copy_from_slice(&raw_px.to_le_bytes());
    b[24..32].copy_from_slice(&raw_sz.to_le_bytes());
    let asset = spec.opt("asset").map(Json::as_u64).unwrap_or(0) as u32;
    b[32..36].copy_from_slice(&asset.to_le_bytes());
    if let Some(Json::Str(cloid_hex)) = spec.opt("cloid") {
        b[36] = 1;
        b[37..53].copy_from_slice(&parse_cloid(cloid_hex));
    }
    b[53] = u8::from(spec.get("side").as_u64() == 0);
    b[54] = u8::from(spec.opt("reduce_only").map(Json::as_bool).unwrap_or(false));
    b
}

#[derive(Default)]
struct DummyBook {
    blp: BTreeMap<usize, u64>,
}

impl Book for DummyBook {
    fn dexes(&self) -> &[Dex] {
        &[]
    }
    fn capacity(&self, _: &AccountState, _: usize) -> Option<(i64, i64)> {
        None
    }
    fn risk(&self, _: &AccountState, _: Address, _: usize) -> Result<Risk, DispatchError> {
        Ok(Risk::default())
    }
    fn blp_tokens(&self) -> &BTreeMap<usize, u64> {
        &self.blp
    }
    fn blp_balances(&self, _: Address, _: usize) -> Option<[u64; 2]> {
        None
    }
    fn adjust_blp(&mut self, _: &mut AccountState, _: Address, _: usize, _: u8) {}
    fn transfer(
        &mut self,
        _: &mut Admission<'_>,
        _: Address,
        _: usize,
        _: Direction,
        _: u64,
    ) -> Result<(), DispatchError> {
        Ok(())
    }
}

struct TestWorld {
    ex: Exchange,
    context: OrderContext,
    accounts: AccountState,
    trading_state: TradingState,
    selector: SelectorState,
    restricted: BTreeSet<Address>,
    perp_users: Vec<BTreeSet<Address>>,
    spot_users: BTreeSet<Address>,
    handler: HandlerContext,
    book: DummyBook,
    maker_builders: BTreeMap<u64, exchange::action_wire::user::orders::Builder>,
    delay: DelayConfig,
    priority_alo: bool,
    hype_balance: u64,
}

impl TestWorld {
    fn from_scenario(scen: &Json) -> Self {
        let user_list: Vec<Address> = scen
            .get("users")
            .as_arr()
            .iter()
            .map(|v| user_addr(v.as_str()))
            .collect();
        let cash = scen.get("cash").as_i64();
        let hype_balance = scen.get("hype_balance").as_u64();
        let priority_alo = scen.get("priority_alo").as_bool();
        let halted = scen.get("halted").as_bool();
        let activated = scen.get("activated").as_bool();
        let oracle_px = scen.get("oracle_px").as_u64();

        let mut ex = Exchange::new();
        let mut house = PerpDexClearinghouse {
            perp_meta: PerpMeta::new(
                Pdi(0),
                vec![PerpAssetMeta {
                    name: "ABC".into(),
                    sz_decimals: 2,
                    max_leverage: 25,
                }],
            ),
            oracle_prices: vec![oracle_px as i64],
            ..Default::default()
        };
        house.margin.table_ids = vec![50];
        let tier = MarginTier {
            lower_bound: 0,
            max_leverage: 25,
            maintenance_deduction: 0,
        };
        house.margin.trade_tiers.insert(
            50,
            vec![TradeTier {
                margin: tier,
                cap: None,
            }],
        );
        house.order_caps.reference_prices.insert(ASSET, oracle_px);
        house.order_caps.reset_interval_ms = std::num::NonZeroU64::new(1000);
        house.funding.active_users = Some(Default::default());
        let seen = ExchangeTime::from_words([EPOCH_DAY, 20, 0]).unwrap();
        house.match_bands.insert(
            ASSET,
            MatchBands {
                timed_price: Some((Px(oracle_px), seen)),
                ..Default::default()
            },
        );
        if halted {
            house.halted_perps.insert(ASSET);
        }
        let mut perp_set = BTreeSet::new();
        for &u in &user_list {
            house.funding.accounts.entry(u).or_default().cross_balance = cash;
            perp_set.insert(u);
        }
        ex.dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                house,
            )
            .unwrap();
        ex.next_order_id = 100;
        ex.priority_window_seconds = Some(120.0);
        ex.end_state.special_token = Some(0);
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 8,
                wei_decimals: 8,
            };
            2
        ];
        ex.token_prices.insert(Token(0), 100);

        let now = ExchangeTime::from_words([EPOCH_DAY, 25, 0]).unwrap();
        ex.block_time_ms = now.unix_millis();

        let mut accounts = AccountState::default();
        accounts.vaults.price = Some(1.0);
        accounts.vaults.fee_routes = Some(FeeRoutes {
            rates: vec![],
            remainder: [0xFE; 20],
        });
        accounts.sub_accounts.default_rates = [0.00045, 0.00015, 0.0, 0.0];
        for &u in &user_list {
            accounts.staking.user_balances.insert(u, hype_balance);
        }

        let risk = OrderRisk {
            first_tier_leverage: Some(25),
            account_gate: None,
        };
        let context = OrderContext {
            user: [0; 20],
            markets: [(ASSET, risk)].into(),
            band: 0.25,
            account_mode: 0,
            now,
            activation_time: now,
            counter: if activated { 5001 } else { 100 },
            activation_counter: 5001,
            base_counter: 1,
        };
        let delay = DelayConfig {
            cap_priority: false,
            minimum_delay: 0.0,
            default_delay: 0.5,
            maximum_priority: 1.0,
        };
        let mut handler = HandlerContext::default();
        for &u in &user_list {
            handler.transfer_classes.insert(u, 0);
        }
        Self {
            ex,
            context,
            accounts,
            trading_state: TradingState::default(),
            selector: SelectorState::default(),
            restricted: BTreeSet::new(),
            perp_users: vec![perp_set],
            spot_users: BTreeSet::new(),
            handler,
            book: DummyBook::default(),
            maker_builders: BTreeMap::new(),
            delay,
            priority_alo,
            hype_balance,
        }
    }

    fn house_mut(&mut self) -> &mut PerpDexClearinghouse {
        &mut self
            .ex
            .dex_registry
            .get_mut(registry::Pdi::MAIN)
            .unwrap()
            .clearinghouse
    }

    fn house(&self) -> &PerpDexClearinghouse {
        &self
            .ex
            .dex_registry
            .get(registry::Pdi::MAIN)
            .unwrap()
            .clearinghouse
    }

    fn empty_alias_table() -> AliasTable<'static> {
        AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [123, 987],
        }
    }

    fn run_batch(&mut self, scen_name: &str, op_idx: usize, op: &Json) -> Json {
        let who = user_addr(op.get("user").as_str());
        let bid = op.get("bid").as_u64() as u32;
        let grouping = match op.get("grouping").as_str() {
            "na" => Grouping::Na,
            "normalTpsl" => Grouping::NormalTpsl,
            "positionTpsl" => Grouping::PositionTpsl,
            "p" => Grouping::P(bid),
            other => panic!("unknown grouping {other:?}"),
        };
        let rows: Vec<[u8; 56]> = op.get("rows").as_arr().iter().map(encode_row).collect();
        let batch = Batch {
            first_market: Market::Perp(0),
            rows,
            builder: None,
            grouping,
        };
        self.context.user = who;
        let aliases = Self::empty_alias_table();
        let order_accounts = OrderAccounts {
            aliases: &aliases,
            perp_users: &self.perp_users,
            spot_users: &self.spot_users,
        };
        let mut admission = Admission {
            overrides: Overrides::Tree(&Default::default()),
            aliases: Self::empty_alias_table(),
            restricted: &self.restricted,
            selector: &self.selector,
            state: &mut self.trading_state,
            accounts: &mut self.accounts,
        };
        let pretrade = PerpPretrade {
            context: &self.context,
            priority_alo: self.priority_alo,
            risk_flag: false,
        };
        let ctx = PerpBatchContext {
            pretrade,
            handler: &self.handler,
            admission: &mut admission,
            book: &mut self.book,
            maker_builders: &mut self.maker_builders,
        };
        let outcome = self
            .ex
            .execute_perp_order_batch(
                &batch,
                Some(&self.delay),
                &order_accounts,
                ctx,
                None,
                &mut NoopOverflowSink,
                |e| panic!("unexpected RestOverflow: {e:?}"),
            )
            .expect("execute_perp_order_batch internal error");

        let items = outcome
            .items
            .iter()
            .enumerate()
            .map(|(i, it)| Self::encode_batch_item(scen_name, op_idx, i, it))
            .collect::<Vec<_>>();
        Json::Arr(items)
    }

    fn encode_batch_item(
        scen_name: &str,
        op_idx: usize,
        item_idx: usize,
        item: &Result<PerpOrderReply, PerpBatchError>,
    ) -> Json {
        match item {
            Ok(PerpOrderReply::Filled {
                total_size,
                average_price,
                oid,
                client_id,
            }) => json_obj([
                ("ok", Json::Bool(true)),
                ("tag", Json::Str("filled".into())),
                (
                    "total_size_bits",
                    Json::Str(format!("{:016x}", total_size.to_bits())),
                ),
                (
                    "average_price_bits",
                    Json::Str(format!("{:016x}", average_price.to_bits())),
                ),
                ("oid", Json::Int(*oid as i64)),
                ("cloid", json_opt_str(client_id.map(|c| hex_bytes(&c)))),
            ]),
            Ok(PerpOrderReply::Resting { oid, client_id }) => json_obj([
                ("ok", Json::Bool(true)),
                ("tag", Json::Str("resting".into())),
                ("oid", Json::Int(*oid as i64)),
                ("cloid", json_opt_str(client_id.map(|c| hex_bytes(&c)))),
            ]),
            Ok(PerpOrderReply::WaitingForFill) => json_obj([
                ("ok", Json::Bool(true)),
                ("tag", Json::Str("waitingForFill".into())),
            ]),
            Ok(PerpOrderReply::WaitingForTrigger) => json_obj([
                ("ok", Json::Bool(true)),
                ("tag", Json::Str("waitingForTrigger".into())),
            ]),
            Err(PerpBatchError::MarginChange { market }) => json_obj([
                ("ok", Json::Bool(false)),
                ("status", Json::Str("0x52".into())),
                ("market", Json::Str(market.clone())),
            ]),
            Err(PerpBatchError::Delay(err)) => json_obj([
                ("ok", Json::Bool(false)),
                ("status", Json::Str(format!("{:#x}", *err as u16))),
            ]),
            Err(PerpBatchError::Order(err)) => {
                let st = err.status().unwrap_or_else(|| {
                    panic!(
                        "scenario {scen_name} op[{op_idx}] item[{item_idx}] OrderError missing status: {err:?}"
                    )
                });
                let mut m = BTreeMap::new();
                m.insert("ok".to_string(), Json::Bool(false));
                m.insert("status".to_string(), Json::Str(format!("{st:#x}")));
                match *err {
                    OrderError::Market { external, reason } => {
                        m.insert("external".to_string(), Json::Int(external as i64));
                        m.insert("reason".to_string(), Json::Int((reason ^ LIMIT_TAG) as i64));
                    }
                    OrderError::PerpMinimum {
                        external,
                        limit_bits,
                    } => {
                        m.insert("external".to_string(), Json::Int(external as i64));
                        m.insert("reason".to_string(), Json::Int(1));
                        m.insert(
                            "limit_bits".to_string(),
                            Json::Str(format!("{limit_bits:016x}")),
                        );
                    }
                    OrderError::PostOnlyCross {
                        external,
                        bid_bits,
                        ask_bits,
                    } => {
                        m.insert("external".to_string(), Json::Int(external as i64));
                        m.insert("reason".to_string(), Json::Int(6));
                        m.insert("bid_bits".to_string(), Json::Str(format!("{bid_bits:016x}")));
                        m.insert("ask_bits".to_string(), Json::Str(format!("{ask_bits:016x}")));
                    }
                    OrderError::Band { percent_bits } => {
                        m.insert(
                            "payload_bits".to_string(),
                            Json::Str(format!("{percent_bits:016x}")),
                        );
                    }
                    OrderError::Notional { limit_bits } => {
                        m.insert(
                            "payload_bits".to_string(),
                            Json::Str(format!("{limit_bits:016x}")),
                        );
                    }
                    OrderError::TradingMode(mode) => {
                        m.insert("mode".to_string(), Json::Int(mode as i64));
                    }
                    OrderError::MissingMidpoint { external } => {
                        m.insert("external".to_string(), Json::Int(external as i64));
                    }
                    OrderError::Status(_) => {}
                    other => panic!("unexpected OrderError variant {other:?}"),
                }
                Json::Obj(m)
            }
        }
    }

    fn run_modify(&mut self, op: &Json) -> Json {
        let who = user_addr(op.get("user").as_str());
        let target = match op.get("target") {
            Json::Str(hex) => ModifyTarget::Client(parse_cloid(hex)),
            Json::Int(id) => ModifyTarget::Oid(*id as u64),
            other => panic!("bad modify target {other:?}"),
        };
        let row = encode_row(op.get("row"));
        let always = op.get("always").as_bool();
        self.context.user = who;
        let pretrade = PerpPretrade {
            context: &self.context,
            priority_alo: self.priority_alo,
            risk_flag: false,
        };
        let exec_ctx = PerpExecutionContext {
            accounts: &mut self.accounts,
            mode: 0,
            maker_builders: &self.maker_builders,
        };
        let mut removals = Vec::new();
        let result = self.ex.modify_perp_limit_with_removals(
            target,
            &row,
            always,
            pretrade,
            exec_ctx,
            &mut NoopOverflowSink,
            |e| panic!("unexpected RestOverflow in modify: {e:?}"),
            |event| {
                let record = match event {
                    ModifyRemovalEvent::Level(level) => {
                        let word = |offset: usize| {
                            u64::from_le_bytes(std::array::from_fn(|i| {
                                level.prefix[offset + i].expect("initialized level field")
                            }))
                        };
                        [word(0), word(8), word(48)]
                    }
                    ModifyRemovalEvent::Status { oid, code } => [3, u64::from(code), oid],
                };
                removals.push(Json::Arr(record.map(|v| Json::Int(v as i64)).to_vec()));
            },
        );
        if let Some(expected) = op.get("expected").opt("removals") {
            assert_eq!(Json::Arr(removals), *expected, "modify removal journal");
        }
        match result {
            Ok(_) => json_obj([("status", Json::Str("0x1a2".into()))]),
            Err(err) => {
                let st = err.status().expect("PerpModifyError missing status");
                let mut m = BTreeMap::new();
                m.insert("status".to_string(), Json::Str(format!("{st:#x}")));
                if let PerpModifyError::NotPlaced(inner) = err {
                    match inner {
                        OrderError::Market { reason, .. } => {
                            m.insert("reason".to_string(), Json::Int((reason ^ LIMIT_TAG) as i64));
                        }
                        OrderError::PerpMinimum { limit_bits, .. } => {
                            m.insert("reason".to_string(), Json::Int(1));
                            m.insert(
                                "payload_bits".to_string(),
                                Json::Str(format!("{limit_bits:016x}")),
                            );
                        }
                        OrderError::PostOnlyCross { bid_bits, .. } => {
                            m.insert("reason".to_string(), Json::Int(6));
                            m.insert(
                                "payload_bits".to_string(),
                                Json::Str(format!("{bid_bits:016x}")),
                            );
                        }
                        other => panic!("unexpected modify inner error {other:?}"),
                    }
                }
                Json::Obj(m)
            }
        }
    }

    fn run_cancel(&mut self, op: &Json) -> i64 {
        let who = user_addr(op.get("user").as_str());
        let oid = op.get("oid").as_u64();
        let res = self
            .ex
            .cancel_perp_order(ASSET, &who, oid, &mut NoopOverflowSink, |e| {
                panic!("unexpected RestOverflow in cancel: {e:?}")
            })
            .expect("cancel_perp_order internal error");
        if res.is_some() { 2 } else { 0 }
    }

    fn snapshot(&mut self) -> Json {
        let mut levels = Vec::new();
        let mut cloids = BTreeMap::new();
        let (last_trade_px, total_sz) = match self.ex.perp_books.get_mut(&ASSET) {
            None => (0u64, 0u64),
            Some(book) => {
                let last = book.last_trade_px().map_or(0, |p| p.0);
                let tot = book.total_sz().0;
                let open: Vec<_> = book.open_orders().into_iter().cloned().collect();
                for side in [Side::Bid, Side::Ask] {
                    for lv in book.l2_levels(side, usize::MAX) {
                        let mut orders = Vec::new();
                        for r in open
                            .iter()
                            .filter(|r| r.side == side && r.limit_px == lv.px)
                        {
                            let (tif, _) = book.order_terms(r.oid).unwrap();
                            let prio = book.order_priority(r.oid).unwrap_or(0);
                            orders.push(json_obj([
                                ("oid", Json::Int(r.oid as i64)),
                                ("user", Json::Str(user_name(&r.user))),
                                ("sz", Json::Int(r.sz.0 as i64)),
                                ("orig_sz", Json::Int(r.orig_sz.0 as i64)),
                                ("reduce_only", Json::Bool(r.reduce_only)),
                                ("tif", Json::Int(tif as u8 as i64)),
                                ("cloid", json_opt_str(r.cloid.map(|c| hex_bytes(&c)))),
                                ("parent_oid", json_opt_u64(r.parent_oid)),
                                ("peer_oid", json_opt_u64(r.peer_oid)),
                                (
                                    "child_oids",
                                    Json::Arr(
                                        r.child_oids
                                            .iter()
                                            .map(|&id| Json::Int(id as i64))
                                            .collect(),
                                    ),
                                ),
                                ("priority_bid", Json::Int(prio as i64)),
                            ]));
                        }
                        levels.push(json_obj([
                            ("side", Json::Int(side.as_u8() as i64)),
                            ("px", Json::Int(lv.px.0 as i64)),
                            ("total_sz", Json::Int(lv.sz.0 as i64)),
                            ("orders", Json::Arr(orders)),
                        ]));
                    }
                }
                for ((who, c), oid) in book.cloid_entries() {
                    cloids.insert(
                        format!("{}:{}", user_name(&who), hex_bytes(&c)),
                        Json::Int(oid as i64),
                    );
                }
                (last, tot)
            }
        };

        let mut stored_entries: Vec<(String, u64, Json)> = Vec::new();
        for ((asset, who), orders) in &self.ex.open_orders.perp_stored {
            assert_eq!(*asset, ASSET);
            let who_name = user_name(who);
            for (&oid, s) in orders {
                let PerpTriggerRule::Fixed {
                    condition,
                    unspecified,
                } = s.rule
                else {
                    panic!("unexpected trailing trigger in batch test");
                };
                let trigger_kind = match condition.tpsl {
                    Tpsl::Tp => 0,
                    Tpsl::Sl => 1,
                };
                let rec = json_obj([
                    ("user", Json::Str(who_name.clone())),
                    ("oid", Json::Int(oid as i64)),
                    ("side", Json::Int(s.order.side.as_u8() as i64)),
                    ("px", Json::Int(s.order.limit_px.0 as i64)),
                    (
                        "lots",
                        Json::Int(if unspecified { 0 } else { s.order.sz.0 as i64 }),
                    ),
                    ("unspecified", Json::Bool(unspecified)),
                    ("reduce_only", Json::Bool(s.order.reduce_only)),
                    ("trigger_px", Json::Int(condition.trigger_px.0 as i64)),
                    ("is_market", Json::Bool(condition.is_market)),
                    ("trigger_kind", Json::Int(trigger_kind)),
                    ("cloid", json_opt_str(s.order.cloid.map(|c| hex_bytes(&c)))),
                    ("parent_oid", json_opt_u64(s.parent_oid)),
                    ("peer_oid", json_opt_u64(s.peer_oid)),
                    (
                        "child_oids",
                        Json::Arr(
                            s.child_oids
                                .iter()
                                .map(|&id| Json::Int(id as i64))
                                .collect(),
                        ),
                    ),
                ]);
                stored_entries.push((who_name.clone(), oid, rec));
            }
        }
        stored_entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let stored = stored_entries.into_iter().map(|(_, _, v)| v).collect();

        let house = self.house();
        let mut lev_index = house.funding.leverage_users.clone();
        lev_index.extend(house.margin.leverage_index.clone());
        let mut user_rows: Vec<(String, Json)> = Vec::new();
        for (who, acc) in &house.funding.accounts {
            let who_name = user_name(who);
            let open_orders = self.ex.open_orders.counts.get(who).copied().unwrap_or(0);
            let (pos_size, pos_table_id) = match acc.positions.get(&ASSET.0) {
                Some(p) => (
                    p.size,
                    Some(u64::from(house.margin.terms[&(*who, ASSET)].table_id)),
                ),
                None => (0, None),
            };
            let leverage_aggregate = lev_index.get(who).map_or(0, |u| u.aggregate);
            user_rows.push((
                who_name.clone(),
                json_obj([
                    ("user", Json::Str(who_name)),
                    ("cross_balance", Json::Int(acc.cross_balance)),
                    ("open_orders", Json::Int(open_orders as i64)),
                    ("pos_size", Json::Int(pos_size)),
                    ("pos_table_id", json_opt_u64(pos_table_id)),
                    ("leverage_aggregate", Json::Int(leverage_aggregate as i64)),
                ]),
            ));
        }
        user_rows.sort_by(|a, b| a.0.cmp(&b.0));
        let users_state = user_rows.into_iter().map(|(_, v)| v).collect();

        let mut prio_totals = BTreeMap::new();
        for (who, t) in &self.ex.priority_totals {
            prio_totals.insert(
                user_name(who),
                Json::Arr(vec![
                    Json::Int(t.paid as i64),
                    Json::Int(t.quote as i64),
                    Json::Int(t.alias_net),
                    Json::Int(t.perp),
                ]),
            );
        }

        let mut staking = BTreeMap::new();
        for (who, &bal) in &self.accounts.staking.user_balances {
            if bal != self.hype_balance {
                staking.insert(user_name(who), Json::Int(bal as i64));
            }
        }

        json_obj([
            (
                "attempts",
                Json::Int(self.ex.placement_counters.attempts as i64),
            ),
            (
                "successes",
                Json::Int(self.ex.placement_counters.successes as i64),
            ),
            ("next_order_id", Json::Int(self.ex.next_order_id as i64)),
            (
                "book",
                json_obj([
                    ("last_trade_px", Json::Int(last_trade_px as i64)),
                    ("total_sz", Json::Int(total_sz as i64)),
                ]),
            ),
            ("levels", Json::Arr(levels)),
            ("stored", Json::Arr(stored)),
            ("cloids", Json::Obj(cloids)),
            ("users", Json::Arr(users_state)),
            ("priority_totals", Json::Obj(prio_totals)),
            ("staking_balances", Json::Obj(staking)),
        ])
    }

    fn replay_scenario(scen: &Json) {
        let scen_name = scen.get("scenario").as_str();
        let mut world = Self::from_scenario(scen);
        for (idx, op) in scen.get("ops").as_arr().iter().enumerate() {
            match op.get("op").as_str() {
                "batch" => {
                    let expected = op.get("expected");
                    let actual_items = world.run_batch(scen_name, idx, op);
                    assert_eq!(
                        actual_items,
                        *expected.get("items"),
                        "scenario {scen_name} op[{idx}] batch items diverged from #115"
                    );
                    let actual_state = world.snapshot();
                    assert_eq!(
                        actual_state,
                        *expected.get("state"),
                        "scenario {scen_name} op[{idx}] batch state diverged from #115"
                    );
                }
                "modify" => {
                    let expected = op.get("expected");
                    let actual_reply = world.run_modify(op);
                    assert_eq!(
                        actual_reply,
                        *expected.get("reply"),
                        "scenario {scen_name} op[{idx}] modify reply diverged from #115"
                    );
                    let actual_state = world.snapshot();
                    assert_eq!(
                        actual_state,
                        *expected.get("state"),
                        "scenario {scen_name} op[{idx}] modify state diverged from #115"
                    );
                }
                "cancel" => {
                    let expected = op.get("expected");
                    let actual_code = world.run_cancel(op);
                    assert_eq!(
                        actual_code,
                        expected.get("code").as_i64(),
                        "scenario {scen_name} op[{idx}] cancel code diverged from #115"
                    );
                    let actual_state = world.snapshot();
                    assert_eq!(
                        actual_state,
                        *expected.get("state"),
                        "scenario {scen_name} op[{idx}] cancel state diverged from #115"
                    );
                }
                "set_opened" => {
                    let who = user_addr(op.get("user").as_str());
                    let count = op.get("count").as_u64();
                    world.ex.open_orders.counts.insert(who, count);
                }
                "set_cash" => {
                    let who = user_addr(op.get("user").as_str());
                    let cash = op.get("cash").as_i64();
                    world
                        .house_mut()
                        .funding
                        .accounts
                        .get_mut(&who)
                        .unwrap()
                        .cross_balance = cash;
                }
                "set_pos_table_id" => {
                    let who = user_addr(op.get("user").as_str());
                    let table_id = op.get("table_id").as_u64() as u32;
                    world
                        .house_mut()
                        .margin
                        .terms
                        .get_mut(&(who, ASSET))
                        .unwrap()
                        .table_id = table_id;
                }
                "set_staking_balance" => {
                    let who = user_addr(op.get("user").as_str());
                    let balance = op.get("balance").as_u64();
                    world.accounts.staking.user_balances.insert(who, balance);
                }
                "set_halted" => {
                    let halted = op.get("halted").as_bool();
                    if halted {
                        world.house_mut().halted_perps.insert(ASSET);
                    } else {
                        world.house_mut().halted_perps.remove(&ASSET);
                    }
                }
                "set_activated" => {
                    let activated = op.get("activated").as_bool();
                    world.context.counter = if activated { 5001 } else { 100 };
                }
                other => panic!("unknown op {other:?} in {scen_name}"),
            }
        }
    }
}

fn load_scenarios() -> Vec<Json> {
    VECTORS_JSONL
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| Json::parse(line).expect("valid JSONL line in vectors.jsonl"))
        .collect()
}

#[test]
fn replay_all_node115_order_batch_scenarios() {
    let scenarios = load_scenarios();
    assert_eq!(scenarios.len(), 12, "expected 12 emulated #115 scenarios");
    let mut categories = BTreeSet::new();
    for scen in &scenarios {
        categories.insert(scen.get("category").as_str().to_string());
        TestWorld::replay_scenario(scen);
    }
    assert_eq!(
        categories,
        BTreeSet::from([
            "boundary_and_errors".to_string(),
            "failed_risk_checks".to_string(),
            "modify_cancel_and_partial".to_string(),
            "valid_batch_placement".to_string(),
        ])
    );
}

/// Regression check for Divergence #3: `execute_perp_batch` (the existing
/// ordinary batch entry point) must accept trigger rows in `Na` batches
/// rather than failing early with `InvalidState`.
#[test]
fn execute_perp_batch_accepts_mixed_limit_and_trigger() {
    let scen = load_scenarios()
        .into_iter()
        .find(|s| s.get("scenario").as_str() == "na_trigger_and_mixed_batch")
        .expect("na_trigger_and_mixed_batch scenario");
    let mut world = TestWorld::from_scenario(&scen);
    let op = &scen.get("ops").as_arr()[0];
    let who = user_addr(op.get("user").as_str());
    let rows: Vec<[u8; 56]> = op.get("rows").as_arr().iter().map(encode_row).collect();
    let batch = Batch {
        first_market: Market::Perp(0),
        rows,
        builder: None,
        grouping: Grouping::Na,
    };
    world.context.user = who;
    let aliases = TestWorld::empty_alias_table();
    let order_accounts = OrderAccounts {
        aliases: &aliases,
        perp_users: &world.perp_users,
        spot_users: &world.spot_users,
    };
    let mut admission = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: TestWorld::empty_alias_table(),
        restricted: &world.restricted,
        selector: &world.selector,
        state: &mut world.trading_state,
        accounts: &mut world.accounts,
    };
    let res = world
        .ex
        .execute_perp_batch(
            &batch,
            &order_accounts,
            PerpBatchContext {
                pretrade: PerpPretrade {
                    context: &world.context,
                    priority_alo: false,
                    risk_flag: false,
                },
                handler: &world.handler,
                admission: &mut admission,
                book: &mut world.book,
                maker_builders: &mut world.maker_builders,
            },
            None,
            &mut NoopOverflowSink,
            |e| panic!("unexpected RestOverflow: {e:?}"),
        )
        .expect("execute_perp_batch must accept mixed limit + trigger rows");
    assert_eq!(res.batch.replies.len(), 2);
    assert_eq!(res.batch.replies[0].unwrap().oid, 100);
    assert_eq!(res.batch.replies[1].unwrap().oid, 101);
    assert!(world.ex.perp_stored_order(ASSET, &who, 101).is_some());
}

/// Regression check for Divergence #4 (`0x3c43150`): `perp_trade_limits`
/// resolves built-in simple margin tables (`1 <= table_id < 50`) without
/// requiring an entry in custom `trade_tiers`.
#[test]
fn perp_trade_limits_resolves_builtin_margin_tables_below_50() {
    let scen = load_scenarios()
        .into_iter()
        .find(|s| s.get("scenario").as_str() == "na_multi_rest_and_cloids")
        .unwrap();
    let mut world = TestWorld::from_scenario(&scen);
    // Switch asset 0 to built-in simple margin table 20 (no entry in trade_tiers).
    world.house_mut().margin.table_ids = vec![20];
    world.house_mut().margin.trade_tiers.clear();
    let op = &scen.get("ops").as_arr()[0];
    let items = world.run_batch("builtin_table_20", 0, op);
    assert_eq!(items.as_arr().len(), 3);
    assert!(items.as_arr().iter().all(|it| it.get("ok").as_bool()));
}

/// Regression check for `#115` `0x55f7355 -> 0x5593810`: trigger orders must
/// pass through `with_placement_account` before branching into
/// `store_perp_trigger`, and internal errors without a native status
/// (`OrderError::AccountState(InvalidReference(0x3c))`) must propagate as
/// `Err(...)` in `Grouping::Na` just as in `NormalTpsl`/`PositionTpsl`.
#[test]
fn trigger_orders_use_with_placement_account_and_propagate_internal_errors() {
    let scen = load_scenarios()
        .into_iter()
        .find(|s| s.get("scenario").as_str() == "na_trigger_and_mixed_batch")
        .unwrap();
    let op = &scen.get("ops").as_arr()[0];
    let who = user_addr(op.get("user").as_str());
    // Take only the trigger row (index 1).
    let trigger_row = encode_row(&op.get("rows").as_arr()[1]);
    let batch = Batch {
        first_market: Market::Perp(0),
        rows: vec![trigger_row],
        builder: None,
        grouping: Grouping::Na,
    };

    // Removing `transfer_classes` causes `with_placement_account` ->
    // `accounts.windows.check` to return `InvalidReference(0x3c)`.
    let mut world = TestWorld::from_scenario(&scen);
    world.handler.transfer_classes.remove(&who);
    world.context.user = who;
    let aliases = TestWorld::empty_alias_table();
    let order_accounts = OrderAccounts {
        aliases: &aliases,
        perp_users: &world.perp_users,
        spot_users: &world.spot_users,
    };
    let mut admission = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: TestWorld::empty_alias_table(),
        restricted: &world.restricted,
        selector: &world.selector,
        state: &mut world.trading_state,
        accounts: &mut world.accounts,
    };
    let err = world
        .ex
        .execute_perp_order_batch(
            &batch,
            Some(&world.delay),
            &order_accounts,
            PerpBatchContext {
                pretrade: PerpPretrade {
                    context: &world.context,
                    priority_alo: false,
                    risk_flag: false,
                },
                handler: &world.handler,
                admission: &mut admission,
                book: &mut world.book,
                maker_builders: &mut world.maker_builders,
            },
            None,
            &mut NoopOverflowSink,
            |e| panic!("unexpected RestOverflow: {e:?}"),
        )
        .expect_err("Na trigger batch must propagate internal with_placement_account error");
    assert_eq!(err, OrderError::AccountState(DispatchError::InvalidReference(0x3c)));

    // Same check for `execute_perp_batch` (`perp_fill_priority.rs`):
    let mut world2 = TestWorld::from_scenario(&scen);
    world2.handler.transfer_classes.remove(&who);
    world2.context.user = who;
    let order_accounts2 = OrderAccounts {
        aliases: &aliases,
        perp_users: &world2.perp_users,
        spot_users: &world2.spot_users,
    };
    let mut admission2 = Admission {
        overrides: Overrides::Tree(&Default::default()),
        aliases: TestWorld::empty_alias_table(),
        restricted: &world2.restricted,
        selector: &world2.selector,
        state: &mut world2.trading_state,
        accounts: &mut world2.accounts,
    };
    let res2 = world2
        .ex
        .execute_perp_batch(
            &batch,
            &order_accounts2,
            PerpBatchContext {
                pretrade: PerpPretrade {
                    context: &world2.context,
                    priority_alo: false,
                    risk_flag: false,
                },
                handler: &world2.handler,
                admission: &mut admission2,
                book: &mut world2.book,
                maker_builders: &mut world2.maker_builders,
            },
            None,
            &mut NoopOverflowSink,
            |e| panic!("unexpected RestOverflow: {e:?}"),
        )
        .expect("execute_perp_batch wraps per-row OrderError in replies");
    assert_eq!(
        res2.batch.replies,
        vec![Err(OrderError::AccountState(DispatchError::InvalidReference(0x3c)))]
    );
}

/// Self-check ensuring a tampered expected vector actually panics rather than
/// passing vacuously.
#[test]
#[should_panic(expected = "diverged from #115")]
fn tampered_vector_is_detected() {
    let mut scen = load_scenarios()
        .into_iter()
        .find(|s| s.get("scenario").as_str() == "na_multi_rest_and_cloids")
        .unwrap();
    if let Json::Obj(ref mut root) = scen {
        if let Some(Json::Arr(ref mut ops)) = root.get_mut("ops") {
            if let Json::Obj(ref mut op0) = ops[0] {
                if let Some(Json::Obj(ref mut exp)) = op0.get_mut("expected") {
                    if let Some(Json::Obj(ref mut state)) = exp.get_mut("state") {
                        state.insert("next_order_id".to_string(), Json::Int(999));
                    }
                }
            }
        }
    }
    TestWorld::replay_scenario(&scen);
}

const LINKED_MODIFY: &str =
    include_str!("../../../research/work-items/RE-010-i3919-pair23-A-exchange/vectors.jsonl");

/// Whole #115 calls from linked NormalTpsl and PositionTpsl batches. Check
/// every intermediate reply, book, stored links, client IDs and account state.
#[test]
fn linked_modify_matches_node115_after_each_operation() {
    let mut names = BTreeSet::new();
    let mut modifies = 0;
    for line in LINKED_MODIFY.lines() {
        let scenario = Json::parse(line).expect("valid linked-order scenario");
        assert!(names.insert(scenario.get("scenario").as_str().to_owned()));
        for op in scenario.get("ops").as_arr() {
            if op.get("op").as_str() == "modify" {
                op.get("expected").get("removals").as_arr();
                modifies += 1;
            }
        }
        TestWorld::replay_scenario(&scenario);
    }
    assert_eq!((names.len(), modifies), (19, 27));
}

#[test]
#[should_panic(expected = "modify removal journal")]
fn linked_modify_detects_only_a_changed_status_code() {
    let row = LINKED_MODIFY.lines().next().unwrap();
    let tampered = row.replacen("[3,2,100]", "[3,9,100]", 1);
    let scenario = Json::parse(&tampered).unwrap();
    TestWorld::replay_scenario(&scenario);
}
