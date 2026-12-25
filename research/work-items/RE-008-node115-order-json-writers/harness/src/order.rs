//! Order of the action wire (field names and order after `src/node115-alt-trading-action-serialize`, MIT).
use serde::{Serialize, Serializer};
/// Stand-in for the decimal text of a 1e-8 quantity (0x41c57f0): a separate function `u64 -> String`.
#[inline(never)]
pub fn decimal(value: u64) -> String {
    assert!(value <= i64::MAX as u64, "decimal overflow");
    let text = format!("{}.{:08}", value / 100_000_000, value % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}
#[derive(Clone, Copy, Serialize)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy, Serialize)]
#[serde(into = "TriggerWireSerde")]
pub struct Trigger { pub is_market: bool, pub trigger_px: u64, pub tpsl: Tpsl }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde { pub is_market: bool, pub trigger_px: String, pub tpsl: Tpsl }
impl From<Trigger> for TriggerWireSerde {
    fn from(t: Trigger) -> Self {
        let Trigger { is_market, trigger_px, tpsl } = t;
        Self { is_market, tpsl, trigger_px: decimal(trigger_px) }
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderTypeWire { Limit { tif: Tif }, Trigger(Trigger) }
#[derive(Clone, Copy)]
pub struct Cloid(pub [u8; 16]);
impl Serialize for Cloid {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { super::types::serialize_raw(&mut [0u8; 34], &self.0, s) }
}
#[derive(Clone, Copy, Serialize)]
pub struct AssetWire(pub u32);
#[derive(Clone, Serialize)]
#[serde(into = "OrderWireSerde")]
pub struct Order {
    pub asset: u32, pub is_buy: bool, pub limit_px: u64, pub sz: u64, pub reduce_only: bool,
    pub order_type: OrderTypeWire, pub cloid: Option<Cloid>,
}
#[derive(Serialize)]
pub struct OrderWireSerde {
    pub a: AssetWire, pub b: bool, pub p: String, pub s: String, pub r: bool, pub t: OrderTypeWire,
    #[serde(skip_serializing_if = "Option::is_none")] pub c: Option<Cloid>,
}
impl From<Order> for OrderWireSerde {
    fn from(o: Order) -> Self {
        let Order { asset, is_buy, limit_px, sz, reduce_only, order_type, cloid } = o;
        Self { a: AssetWire(asset), b: is_buy, p: decimal(limit_px), s: decimal(sz), r: reduce_only, t: order_type, c: cloid }
    }
}
/// Further records: they give the field writers extra callers, so that those stay separate functions.
#[derive(Serialize)]
pub struct A { a: bool, b: String, c: Tpsl }
#[derive(Serialize)]
pub struct B { x: String, y: bool, t: Tif }
#[derive(Serialize)]
pub struct C { k: Tpsl, z: bool, q: String, t: Tif }
#[derive(Serialize)]
pub enum Other { One { tif: u64 }, Two(String), Three { tif: Tif, a: u64 } }
#[derive(Serialize)]
pub struct B2 { x: String, y: bool }
#[derive(Serialize)]
pub struct C2 { k: Tpsl, z: bool, q: String }
#[derive(Serialize)]
pub enum Other4 { One { tif: u64 }, Two(String), Three { tif: u64, a: u64 }, Zero {} }
#[derive(Serialize)]
pub struct T2(pub Tif);
