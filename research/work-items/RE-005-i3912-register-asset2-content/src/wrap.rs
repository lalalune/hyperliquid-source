//! Wrappers.
use serde::Serialize;

#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Serialize)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Serialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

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

