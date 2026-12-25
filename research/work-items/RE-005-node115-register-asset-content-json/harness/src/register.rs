//! The request.
use crate::{mode::{MarginMode, MarginTableId}, wrap::*};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest2 {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: Unvalidated<DecimalString>,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub margin_mode: MarginMode,
}

/// The first form of the request.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: Unvalidated<DecimalString>,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub only_isolated: bool,
}
