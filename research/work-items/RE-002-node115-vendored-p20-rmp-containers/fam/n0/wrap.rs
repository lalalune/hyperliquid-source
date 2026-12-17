//! Named wrappers around fixed tuples.
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct SideMap<T>(pub (T, T));
#[derive(Serialize, Default)]
pub struct OracleKindMap<T>(pub (T, T, T));
#[derive(Serialize, Default)]
pub struct SetGlobalOracleKindMap(pub (Option<String>, Option<String>));
#[derive(Serialize, Default)]
pub struct FeeRateMapSerde(pub (f64, f64, f64, f64));
#[derive(Serialize, Default)]
pub struct UnvalidatedCollection<T>(pub T);
#[derive(Serialize, Default)]
pub struct Sz(pub u64);
#[derive(Serialize, Default)]
pub struct Px(pub u64);
#[derive(Serialize, Default)]
pub struct Token(pub u64);
