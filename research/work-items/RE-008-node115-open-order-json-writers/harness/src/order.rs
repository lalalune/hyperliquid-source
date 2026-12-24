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
#[derive(Serialize)]
pub struct C { k: Tpsl, z: bool, q: String, t: Tif }
