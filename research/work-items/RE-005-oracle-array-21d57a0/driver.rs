use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn decode<'a, E: serde::de::Error>(c: Content<'a>) -> Result<SetGlobalOracleKindMap, E> {
    SetGlobalOracleKindMap::deserialize(ContentDeserializer::<E>::new(c))
}
fn scalar<'a, E: serde::de::Error>(c: Content<'a>) -> Result<ScalarUpdates, E> {
    serde::Deserialize::deserialize(ContentDeserializer::<E>::new(c))
}
fn string<'a, E: serde::de::Error>(c: Content<'a>) -> Result<String, E> {
    String::deserialize(ContentDeserializer::<E>::new(c))
}
fn main() {
    if !cfg!(isolated) {
        black_box(string::<serde_json::Error> as fn(_) -> _);
        black_box(string::<rmp_serde::decode::Error> as fn(_) -> _);
    }
    black_box(scalar::<serde_json::Error> as fn(_) -> _);
    black_box(scalar::<rmp_serde::decode::Error> as fn(_) -> _);
    black_box(decode::<serde_json::Error> as fn(_) -> _);
    black_box(decode::<rmp_serde::decode::Error> as fn(_) -> _);
}
use node115_alt_trading_action_deserialize::types::{DecimalString, Unvalidated};
type Price = Unvalidated<DecimalString>;

#[derive(Deserialize)]
pub struct SetGlobalOracleKindMap(pub [Option<Price>; 2]);
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScalarUpdates {
    pub usdt_usdc_px: Option<Price>,
    pub native_px: Option<Price>,
}
