//! Value types of a small module: its codegen unit is merged with the one of the serde_json writers.
use super::types::Addr;
use serde::{Serialize, Serializer};
/// Another tagged record: a second user of the struct-variant helpers.
#[derive(Serialize)]
#[allow(dead_code)]
pub enum Tagged { One { a: u64 }, Two { b: u64, c: u64 }, Three { d: u64 }, Zero {} }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKeyS { UsdtUsdcPx, NativePx }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKindS { Spot, Mark, ExternalPerp }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKeyS {
    #[serde(rename = "s")] Special(SpecialRefOracleKeyS),
    #[serde(rename = "p")] Perp(u64, OracleKindS),
}
/// Tuple variants with other lengths: they keep the length an argument.
#[derive(Serialize)]
pub enum Tuples { Two(u64, u64), Three(u64, u64, u64), Four(u64, bool, u64, u64), One(u64), Zero() }
#[derive(Serialize)]
pub enum Broadcast { Evm(super::types::TxHash), Broadcaster(super::types::Addr) }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKeyN {
    #[serde(rename = "s")] Special(super::types::SpecialRefOracleKey),
    #[serde(rename = "p")] Perp(super::types::N64, super::types::OracleKind),
}
