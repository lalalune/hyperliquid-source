//! The two inner enums of the price key, in a module of their own.
use serde::Serialize;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialPrice { UsdtUsdcPx, NativePx }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriceKind { Spot, Mark, ExternalPerp }
weight!(heavy);
