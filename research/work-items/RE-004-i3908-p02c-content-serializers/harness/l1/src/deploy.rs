//! Deploy payloads, written through an internally tagged enum.
use crate::unvalidated::*;
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[derive(Serialize)]
pub struct Token(pub u64);

#[derive(Serialize)]
pub struct MaxLeverage(pub u8);

#[derive(Serialize)]
pub struct MarginTableId(pub u32);

#[derive(Serialize)]
pub struct DecimalString(pub String);

#[derive(Serialize)]
pub struct SideMap<T>(pub [T; 2]);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: Unvalidated<MaxLeverage>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    pub description: UnvalidatedString,
    pub margin_tiers: UnvalidatedVec<RawMarginTier>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    StrictIsolated,
    NoCross,
    Normal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest2 {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: Unvalidated<DecimalString>,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub margin_mode: MarginMode,
}

/// Second user of the margin table field.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest {
    pub coin: UnvalidatedString,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub only_isolated: bool,
}

/// Takes the address of the serializers of the payload types for the serializer it is given,
/// as the other users of these functions in the node do.
pub struct Anchor;

impl Serialize for Anchor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        black_box(<Unvalidated<Token> as Serialize>::serialize::<S> as fn(&_, S) -> _);
        black_box(S::serialize_newtype_struct::<String> as fn(S, &'static str, &_) -> _);
        black_box(S::serialize_newtype_struct::<Vec<RawMarginTier>> as fn(S, &'static str, &_) -> _);
        black_box(<S::SerializeStruct as serde::ser::SerializeStruct>::serialize_field::<Unvalidated<MarginTableId>> as fn(&mut _, &'static str, &_) -> _);
        serializer.serialize_unit()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum PerpDeploy {
    RegisterAsset { asset_request: RegisterAssetRequest, dex: UnvalidatedString },
    RegisterAsset2 { asset_request: RegisterAssetRequest2, dex: UnvalidatedString },
    RegisterAsset3 { dex: UnvalidatedString, request: RegisterAssetRequest2 },
    InsertMarginTable { dex: UnvalidatedString, margin_table: RawMarginTable },
    SetMarginTable { table: RawMarginTable, dex: UnvalidatedString },
    SetTiers { margin_tiers: UnvalidatedCollection<Vec<RawMarginTier>>, coin: UnvalidatedString },
    SetMoreTiers { coin: UnvalidatedString, tiers: UnvalidatedCollection<Vec<RawMarginTier>> },
    SetName { coin: UnvalidatedString, px: Unvalidated<DecimalString> },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SpotDeploy {
    RegisterSpot { tokens: SideMap<Unvalidated<Token>> },
    Anchored { anchor: Anchor },
    ChangeSpot { token: Unvalidated<Token>, pair: SideMap<Unvalidated<Token>> },
    Genesis { token: Unvalidated<Token>, max_supply: UnvalidatedString },
    SetToken { token: Unvalidated<Token>, other: Unvalidated<Token> },
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    PerpDeploy(PerpDeploy),
    SpotDeploy(SpotDeploy),
}
