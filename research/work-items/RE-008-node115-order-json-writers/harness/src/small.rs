//! Value types of a small module: its codegen unit is merged with the one of the serde_json writers.
use serde::Serialize;
fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }
#[derive(Serialize)]
pub struct Relationships { #[serde(skip_serializing_if = "Vec::is_empty")] pub c: Vec<super::types::N64>, #[serde(skip_serializing_if = "is_default")] pub p: Option<super::types::N64>, #[serde(skip_serializing_if = "is_default")] pub s: Option<super::types::N64> }
#[derive(Serialize)]
pub struct OrderPair { #[serde(rename = "R")] pub r: Relationships, #[serde(rename = "R")] pub q: Relationships }
