//! Tagged values of a small module: its codegen unit is merged with the one of the serde_json writers.
use super::records::Addr;
use serde::Serialize;
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Fund { Technical, Treasury }
#[derive(Serialize)]
pub enum StakingLink {
    Requested { staking_user: Addr },
    TradingUser { staking_user: Addr },
    StakingUser { trading_user: Addr },
}
/// Another tagged record. With it the field count passed to `serialize_struct_variant` is not one constant.
#[derive(Serialize)]
pub enum Tagged { One { a: u64 }, Two { b: u64, c: u64 }, Three { d: u64 }, Zero {} }
