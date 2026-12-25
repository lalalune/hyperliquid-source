//! Storage types for the row fields. Only the outer projections and Drop
//! requirements are under test. No new encoders for inner structures.
#![allow(dead_code)]

use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::{NonZeroU32, NonZeroU64};

pub type Address = [u8; 20];
pub struct Time {
    date: NonZeroU32,
    seconds: u32,
    nanos: u32,
}
impl Default for Time {
    fn default() -> Self {
        // Epoch default at 0x4063c22 and 0x4063db1.
        Self {
            date: NonZeroU32::new(0xf6401a).unwrap(),
            seconds: 0,
            nanos: 0,
        }
    }
}

pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Self::Ring(VecDeque::new())
    }
}

#[derive(Default)]
pub struct TokenSpec {
    name: String,
    sz_decimals: u8,
    wei_decimals: u8,
}

// The vector visitor scales its length by eight at 0x3d6990f. Drop
// scales the capacity by eight at 0x3d8e220 before sdallocx.
#[repr(transparent)]
pub struct Spot(u64);

pub struct Contract {
    address: Address,
    extra_wei_decimals: i8,
}

pub struct Annotation {
    last_update_time: Time,
    category: String,
    description: String,
    display_name: Option<String>,
    keywords: Vec<String>,
}

#[derive(Default)]
pub enum Abstraction {
    #[default]
    Default,
    Disabled,
    UnifiedAccount,
    PortfolioMargin,
    DexAbstraction,
}

#[derive(Default)]
pub enum Choice {
    #[default]
    First,
    Second,
}

#[derive(Default)]
pub enum Relationship {
    #[default]
    Normal,
    Child,
    Parent {
        children: BTreeSet<Address>,
    },
}

pub struct Follower {
    amount: (f64, u64),
    signed: i64,
    start: Time,
    end: Time,
}

#[derive(Default)]
pub enum Description {
    #[default]
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BorrowLendLiquidation,
    TwapSlice(u64),
    TrailingStopMarket,
}

#[derive(Default)]
pub struct Relationships {
    children: Vec<u64>,
    parent: Option<u64>,
    sibling: Option<u64>,
}

pub struct Builder {
    address: Address,
    fee: u64,
    shares: Vec<(Address, u64)>,
}

#[derive(Default)]
pub struct OrderCore {
    timestamp: u64,
    size: Option<u64>,
    reduce_only: bool,
    relationships: Relationships,
    description: Description,
    client_id: Option<[u8; 16]>,
    builder: Option<Builder>,
    side: Choice,
    limit_px: LimitPx,
}

struct LimitPx(NonZeroU64);
impl Default for LimitPx {
    fn default() -> Self {
        Self(NonZeroU64::MIN)
    }
}

pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Default)]
pub struct PerpMeta {
    universe: Vec<Asset>,
    pdi: u64,
    margins: Map<u32, MarginTable>,
    collateral_token: u64,
    collateral_token_name: String,
}

struct Asset {
    name: String,
    table_id: u32,
    decimals: u8,
    margin_mode: MarginMode,
}

enum MarginMode {
    First,
    Second,
    Third,
}

pub struct MarginTable {
    description: String,
    tiers: Map<u64, Tier>,
    token: u64,
}

pub struct Tier {
    leverage: u8,
    value: u64,
    bound: Option<u64>,
}

#[derive(Default)]
pub struct UserStates {
    user_to_state: IndexMap<Address, UserRow>,
    users_with_positions: BTreeSet<Address>,
    check_all: bool,
    asset_to_oi: Map<u64, i64>,
    open_orders: IndexMap<Address, (IndexMap<u64, PerpData>, u64)>,
    returns: BTreeSet<Address>,
}

struct UserRow {
    signed: i64,
    positions: (Map<u64, Position>, u64),
    daily: Map<u32, (u64, u64)>,
    time: Time,
    pair: (u64, u64),
    word: u64,
}

struct Position {
    size: i64,
    leverage: Leverage,
    table: u32,
    funding: [i64; 3],
    value: u64,
}

enum Leverage {
    Cross(u32),
    Isolated(u32, i64),
}

struct PerpData {
    notional: [u64; 2],
    sizes: [u64; 2],
    position: i64,
    price: NonZeroU64,
    leverage: u32,
}

#[derive(Default)]
struct Window {
    price: f64,
    first: Option<Time>,
    last: Option<Time>,
}

enum SourceKey {
    Simple(Choice),
    Indexed(u64, ThreeWay),
}

#[derive(Default)]
pub enum ThreeWay {
    #[default]
    First,
    Second,
    Third,
}

struct PriceEntry {
    prices: [u64; 3],
    observed: Option<Time>,
    last: u64,
}

struct SourceValue {
    readings: Map<Address, (u64, Time)>,
    latest: Option<NonZeroU64>,
    pair: (NonZeroU64, u64),
}

#[derive(Default)]
struct Guard {
    kind: ThreeWay,
    remaining: u64,
    delta: f64,
    first: bool,
    second: bool,
}

struct OptionalGuard {
    kind: Option<ThreeWay>,
    remaining: Option<u64>,
    delta: Option<f64>,
    first: Option<bool>,
    second: Option<bool>,
}

#[derive(Default)]
pub struct Oracle {
    pxs: Vec<[(u64, u64, Time); 3]>,
    err_duration_guard: Window,
    reference: ReferenceOracle,
    mid_to_spot: (Map<u64, PriceEntry>, Window),
    long_px: Map<u64, PriceEntry>,
    spot: Map<u64, u64>,
    mark: Map<u64, u64>,
    external: Map<u64, u64>,
    windows: Map<SourceKey, Window>,
}

#[derive(Default)]
struct ReferenceOracle {
    values: Map<SourceKey, SourceValue>,
    times: Map<Address, Time>,
    guarded: (Map<SourceKey, OptionalGuard>, Guard),
    windows: Map<SourceKey, Window>,
}

pub enum MainOrHip3 {
    Main {
        recent_oi: Map<u64, i64>,
        max_oi: Map<u64, u64>,
        guard: (u64, NonZeroU64),
        capped: BTreeSet<u64>,
    },
    Hip3 {
        limits: [u64; 6],
        schema: Box<Schema>,
        state: (Time, Time, u64, u8, bool),
        users: IndexMap<Address, u64>,
        optional: Option<(Map<Address, Option<(bool, bool)>>, Map<u64, u64>)>,
        assets: IndexMap<u64, ((f64, ThreeWay), Option<Time>)>,
    },
}

pub struct Schema {
    name: String,
    full_name: String,
    deployer: Address,
    oracle_updater: Option<Address>,
    fee_recipient: Option<Address>,
    asset_to_oi_cap: Map<u64, u64>,
    sub_deployers: Map<u8, BTreeSet<Address>>,
}

impl Default for MainOrHip3 {
    fn default() -> Self {
        Self::Main {
            recent_oi: Map::default(),
            max_oi: Map::default(),
            guard: (0, NonZeroU64::MIN),
            capped: BTreeSet::new(),
        }
    }
}

#[test]
fn nested_layouts() {
    use std::mem::offset_of;
    macro_rules! layout {
        ($t:ty, $size:literal, $($field:ident = $offset:literal),+) => {
            assert_eq!(size_of::<$t>(), $size, stringify!($t));
            $(assert_eq!(offset_of!($t,$field),$offset,stringify!($t.$field));)+
        };
    }
    layout!(Time, 12, date = 0, seconds = 4, nanos = 8);
    layout!(Follower, 48, amount = 0, signed = 16, start = 24, end = 36);
    layout!(
        PerpMeta,
        96,
        universe = 0,
        pdi = 80,
        margins = 48,
        collateral_token = 88,
        collateral_token_name = 24
    );
    layout!(
        Asset,
        32,
        name = 0,
        table_id = 24,
        decimals = 29,
        margin_mode = 28
    );
    layout!(MarginTable, 64, description = 0, tiers = 24, token = 56);
    layout!(Tier, 32, leverage = 24, value = 16, bound = 0);
    layout!(
        UserStates,
        232,
        user_to_state = 0,
        users_with_positions = 176,
        check_all = 224,
        asset_to_oi = 144,
        open_orders = 72,
        returns = 200
    );
    layout!(
        UserRow,
        120,
        signed = 72,
        positions = 0,
        daily = 40,
        time = 104,
        pair = 80,
        word = 96
    );
    layout!(
        Position,
        64,
        size = 16,
        leverage = 0,
        table = 56,
        funding = 24,
        value = 48
    );
    layout!(
        PerpData,
        56,
        notional = 8,
        sizes = 24,
        position = 40,
        price = 0,
        leverage = 48
    );
    layout!(
        Oracle,
        432,
        pxs = 0,
        err_duration_guard = 400,
        reference = 24,
        mid_to_spot = 176,
        long_px = 240,
        spot = 272,
        mark = 304,
        external = 336,
        windows = 368
    );
    layout!(
        ReferenceOracle,
        152,
        values = 0,
        times = 32,
        guarded = 64,
        windows = 120
    );
    layout!(Window, 32, price = 0, first = 8, last = 20);
    layout!(PriceEntry, 48, prices = 0, observed = 32, last = 24);
    layout!(SourceValue, 56, readings = 0, latest = 48, pair = 32);
    layout!(
        OptionalGuard,
        40,
        kind = 34,
        remaining = 0,
        delta = 16,
        first = 32,
        second = 33
    );
    layout!(
        Schema,
        176,
        name = 0,
        full_name = 24,
        deployer = 112,
        oracle_updater = 132,
        fee_recipient = 153,
        asset_to_oi_cap = 48,
        sub_deployers = 80
    );
}
