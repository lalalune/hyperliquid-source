//! The two payloads with the types they hold, as in the traits harness of
//! research/work-items/RE-010-i3912-action-traits-clone-debug (types.rs, payloads.rs), with
//! `L1Map` in its two forms (ring and tree) as l1_map.rs has it.
use crate::l1_map::L1Map;

#[derive(Clone, Copy)]
pub struct Cloid(pub [u8; 16]);
#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Address(pub H160);
#[derive(Clone, Copy)]
pub struct User(pub Address);
#[derive(Clone, Copy)]
pub struct Decibps(pub u64);
#[derive(Clone)]
pub struct PriorityRate(pub u32);
#[derive(Clone)]
pub struct DecimalString(pub String);
#[derive(Clone)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Clone, Copy)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
#[derive(Clone, Copy)]
pub enum Tpsl {
    Tp,
    Sl,
}
#[derive(Clone)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}
#[derive(Clone)]
pub enum OrderTypeWire {
    Limit { tif: Tif },
    Trigger(Trigger),
}
#[derive(Clone)]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderTypeWire,
    pub cloid: Option<Cloid>,
}
#[derive(Clone)]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}
#[derive(Clone, Copy)]
pub struct SubBuilder {
    pub b: User,
    pub s: Decibps,
}
#[derive(Clone)]
pub struct OrderBuilderInfo {
    pub b: User,
    pub f: Decibps,
    pub s: Vec<SubBuilder>,
}
#[derive(Clone)]
pub struct OrderAction {
    pub orders: Vec<Order>,
    pub grouping: GroupingSerde,
    pub builder: Option<OrderBuilderInfo>,
}

#[derive(Clone)]
pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<DecimalString>));
#[derive(Clone)]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,
    pub external_perp_pxs: UnvalidatedMap<String, String>,
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

/// The enclosing enum: #115 clones these payloads from the arms of `Action::clone`.
#[derive(Clone)]
pub enum Action {
    Order(OrderAction),
    SetGlobal(SetGlobalAction),
    Text(String),
}
#[derive(Clone)]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);
