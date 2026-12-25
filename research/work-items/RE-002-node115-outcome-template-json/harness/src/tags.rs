//! Tagged values of a small module: its codegen unit is merged with the one of the serde_json writers.
use super::records::{Addr, L1Map};
use serde::Serialize;
#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: Addr },
    TradingUser { staking_user: Addr },
    StakingUser { trading_user: Addr },
}
/// Another tagged record. With it the field count passed to `serialize_struct_variant` is not one constant.
#[derive(Serialize)]
pub enum Tagged { One { a: u64 }, Two { b: u64, c: u64 }, Three { d: u64 }, Zero {} }
#[derive(Serialize)]
pub struct StakingLinks { pub user_to_staking_link2: L1Map<Addr, StakingLink> }
/// Type names of a typed template field.
#[derive(Serialize, Clone, Copy)]
pub enum TemplateType {
    #[serde(rename = "dateTime")] DateTime,
    #[serde(rename = "date")] Date,
    #[serde(rename = "string")] String,
    #[serde(rename = "shortString")] ShortString,
    #[serde(rename = "hlPerp")] HlPerp,
    #[serde(rename = "uInt")] UInt,
    #[serde(rename = "uDecimal")] UDecimal,
}
