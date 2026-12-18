use serde::Serialize;
use std::{hint::black_box, num::NonZeroU64};
type Value = Option<NonZeroU64>;
#[derive(Serialize)]
struct State<T> {
    #[serde(rename = "M", skip_serializing_if = "Option::is_none")]
    upper: Value,
    #[serde(rename = "m", skip_serializing_if = "Option::is_none")]
    lower: Value,
    sides: [T; 2],
}
fn main() {
    black_box(rmp_serde::to_vec::<State<u64>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<State<i64>> as fn(_) -> _);
}
