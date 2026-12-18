#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::{
    ser::{SerializeMap, SerializeStruct},
    Serialize,
};
use std::hint::black_box;
#[path = "api.rs"]
pub mod legacy;
use legacy::m1::SpotToken;
use legacy::m2::{Coin24, Val8};
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>>;
#[inline(never)]
pub fn extend(v: &mut Vec<u64>, slice: &[u64]) {
    v.extend_from_slice(slice)
}
struct Text(f64);
impl Serialize for Text {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
#[inline(never)]
pub fn entry<T: Serialize>(writer: &mut Writer<'_>, key: &str, v: &T) -> serde_json::Result<()> {
    let mut m = serde::Serializer::serialize_map(writer, None)?;
    m.serialize_entry(key, v)?;
    SerializeMap::end(m)
}
macro_rules! field {
    ($name:ident, $ty:ty, $k:literal) => {
        #[inline(never)]
        pub fn $name(
            w: &mut Writer,
            v1: &$ty,
            v2: &$ty,
            v3: &$ty,
            v4: &$ty,
        ) -> serde_json::Result<()> {
            let mut m = serde::Serializer::serialize_struct(w, "Fields", 4)?;
            m.serialize_field($k, v1)?;
            m.serialize_field($k, v2)?;
            m.serialize_field($k, v3)?;
            m.serialize_field($k, v4)?;
            SerializeStruct::end(m)
        }
    };
}
field!(ctx, Vec<PerpAssetCtxApi>, "assetCtxs");
field!(impact, Option<[Val8; 2]>, "impactPxs");
field!(positions, Vec<FAssetPosition>, "assetPositions");
field!(fund, CumFunding, "cumFunding");
field!(lev, MaxLeverage, "maxLeverage");
#[derive(Serialize)]
#[serde(transparent)]
pub struct MaxLeverage(u8);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotMeta {
    universe: Vec<SpotPair>,
    tokens: Vec<SpotToken>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotPair {
    tokens: [u64; 2],
    name: Coin24,
    index: u64,
    is_canonical: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MarginSummary {
    account_value: Val8,
    total_ntl_pos: Val8,
    total_raw_usd: Val8,
    total_margin_used: Val8,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearinghouseStateApi {
    margin_summary: MarginSummary,
    cross_margin_summary: MarginSummary,
    cross_maintenance_margin_used: Val8,
    withdrawable: Val8,
    asset_positions: Vec<FAssetPosition>,
    time: u64,
}
#[derive(Serialize)]
#[serde(tag = "type", content = "position", rename_all = "camelCase")]
pub enum FAssetPosition {
    OneWay(ApiPosition),
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Leverage {
    Cross {
        value: u32,
    },
    Isolated {
        value: u32,
        #[serde(rename = "rawUsd")]
        raw_usd: Val8,
    },
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CumFunding {
    all_time: Val8,
    since_open: Val8,
    since_change: Val8,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiPosition {
    coin: Coin24,
    szi: Val8,
    leverage: Leverage,
    entry_px: Option<Val8>,
    position_value: Val8,
    unrealized_pnl: Val8,
    return_on_equity: Val8,
    liquidation_px: Option<Val8>,
    margin_used: Val8,
    max_leverage: MaxLeverage,
    cum_funding: CumFunding,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerpAssetCtxApi {
    funding: Val8,
    open_interest: Val8,
    prev_day_px: Val8,
    day_ntl_vlm: Val8,
    premium: Option<Val8>,
    oracle_px: Val8,
    mark_px: Option<Val8>,
    mid_px: Option<Val8>,
    impact_pxs: Option<[Val8; 2]>,
    day_base_vlm: Val8,
}
const _: () = {
    assert!(size_of::<ApiPosition>() == 144 && size_of::<FAssetPosition>() == 144);
    assert!(size_of::<SpotPair>() == 56 && size_of::<SpotToken>() == 168);
    assert!(size_of::<PerpAssetCtxApi>() == 120);
};
#[inline(never)]
pub fn run(
    w: &mut Writer,
    spot: &SpotMeta,
    ch: &ClearinghouseStateApi,
    asset: &ApiPosition,
    ctx: &PerpAssetCtxApi,
) {
    let worker = black_box(legacy::keep_ser_fns());
    let _ = black_box(worker);
    macro_rules! keep { ($($x:expr),*)=>{$(
        entry(w,black_box("value"),black_box(&$x)).unwrap();
    )*}}
    extend(black_box(&mut Vec::new()), black_box(&[1, 2]));
    keep!(
        Text(1.0),
        spot.universe,
        spot.tokens,
        spot.tokens[0],
        asset.leverage,
        asset.cum_funding,
        asset.max_leverage,
        asset.szi,
        asset.entry_px,
        asset.coin,
        ch.margin_summary,
        ch.time,
        ch.asset_positions,
        ctx.impact_pxs
    );
    let xs = black_box(Vec::<PerpAssetCtxApi>::new());
    entry(w, black_box("assetCtxs"), black_box(&xs)).unwrap();
    for _ in 0..3 {
        black_box(spot).serialize(&mut *w).unwrap();
        black_box(ch).serialize(&mut *w).unwrap();
        black_box(ctx).serialize(&mut *w).unwrap();
        black_box(asset).serialize(&mut *w).unwrap();
    }
}
#[path = "web.rs"]
pub mod web;
use legacy::m2::{Addr20, Cloid16, Oid8, Side1};
#[derive(Serialize)]
pub enum Tif {
    Gtc,
    Ioc,
    Alo,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendOpenOrder {
    coin: Coin24,
    side: Side1,
    limit_px: Val8,
    sz: Val8,
    oid: Oid8,
    timestamp: u64,
    trigger_condition: String,
    is_trigger: bool,
    trigger_px: Val8,
    children: Vec<FrontendOpenOrder>,
    is_position_tpsl: bool,
    reduce_only: bool,
    order_type: String,
    orig_sz: Val8,
    tif: Option<Tif>,
    cloid: Option<Cloid16>,
}
field!(tif, Option<Tif>, "tif");

#[derive(Serialize)]
pub struct Pair(u64);
#[derive(Serialize)]
pub struct Token(u64);
#[derive(Serialize)]
pub struct Supply(String);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenSpec {
    name: Coin24,
    sz_decimals: u8,
    wei_decimals: u8,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenDetailsApi {
    token: Token,
    spec: TokenSpec,
    full_name: Option<String>,
    deployer_trading_fee_share: Val8,
    spots: Vec<Pair>,
    max_supply: Option<Val8>,
    hyperliquidity_genesis_balance: Val8,
    total_genesis_balance_wei: String,
    user_genesis_balances: Vec<(Addr20, Supply)>,
    existing_token_genesis_balances: Vec<(Token, Supply)>,
    blacklist_users: Vec<Addr20>,
}
field!(spots, Vec<Pair>, "spots");
field!(users, Vec<(Addr20, Supply)>, "userGenesisBalances");
field!(tokens, Vec<(Token, Supply)>, "existingTokenGenesisBalances");
field!(blacklist, Vec<Addr20>, "blacklistUsers");
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GasAuction {
    start_time_seconds: u64,
    duration_seconds: u64,
    start_gas: Val8,
    current_gas: Option<Val8>,
    end_gas: Option<Val8>,
}
#[repr(C)]
pub struct DeployStatesAuction {
    gas_auction: Option<GasAuction>,
    states: Vec<TokenDetailsApi>,
}
impl Serialize for DeployStatesAuction {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("DeployStatesAuction", 2)?;
        fields.serialize_field("states", &self.states)?;
        fields.serialize_field("gasAuction", &self.gas_auction)?;
        fields.end()
    }
}
const _: () = {
    assert!(size_of::<TokenDetailsApi>() == 216 && size_of::<Option<GasAuction>>() == 56);
    assert!(size_of::<FrontendOpenOrder>() == 168);
};

#[inline(never)]
pub fn more(
    w: &mut Writer,
    o: &FrontendOpenOrder,
    d: &DeployStatesAuction,
    t: &TokenDetailsApi,
    v: &web::m1::WebData2,
) {
    macro_rules! keep { ($($x:expr),*)=>{$(
        entry(w,black_box("value"),black_box(&$x)).unwrap();
    )*}}
    keep!(
        o.tif,
        o.children,
        o.coin,
        o.oid,
        o.cloid,
        o.trigger_condition,
        o.side,
        o.is_trigger,
        d.states,
        d.gas_auction,
        t.spec,
        t.token,
        t.spots,
        t.user_genesis_balances,
        t.existing_token_genesis_balances,
        t.blacklist_users
    );
    v.serialize(w).unwrap();
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenOrderList {
    open_orders: Vec<FrontendOpenOrder>,
}
#[inline(never)]
pub fn exercise() {
    macro_rules! ptr { ($($t:ty),*)=>{$(
       black_box(<$t as serde::Serialize>::serialize::<&mut Writer> as *const ());
    )*} }
    ptr!(
        GasAuction,
        OpenOrderList,
        FrontendOpenOrder,
        DeployStatesAuction,
        TokenDetailsApi,
        web::m1::WebData2,
        SpotMeta,
        ClearinghouseStateApi,
        PerpAssetCtxApi,
        FAssetPosition,
        SpotToken,
        ApiPosition
    );
    black_box([
        more as *const (),
        tif as *const (),
        spots as *const (),
        users as *const (),
        tokens as *const (),
        blacklist as *const (),
        run as *const (),
        ctx as *const (),
        impact as *const (),
        positions as *const (),
        fund as *const (),
        lev as *const (),
    ]);
}
