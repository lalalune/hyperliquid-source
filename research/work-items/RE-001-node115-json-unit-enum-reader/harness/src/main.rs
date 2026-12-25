//! JSON readers of two enums: `serde_json`'s `deserialize_enum` for two unit variants, and a derived reader with a newtype and a struct variant.
#![forbid(unsafe_code)]
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// No variant can be read.
#[derive(Deserialize)]
pub enum Never {}
/// Two unit variants; the names are examples.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Pair { First, Second }
/// Margin mode of a position.
#[derive(Deserialize)]
pub enum Leverage {
    #[serde(rename = "C", alias = "Cross")]
    Cross(RawLeverage),
    #[serde(rename = "I", alias = "Isolated")]
    Isolated {
        #[serde(rename = "l", alias = "leverage")]
        leverage: RawLeverage,
        #[serde(rename = "u", alias = "raw_usd")]
        raw_usd: i64,
    },
}
#[derive(Deserialize)]
pub struct RawLeverage(pub std::num::NonZeroU32);

/// Users of the drop glue of a failed read; they keep the error drop a function that takes an address.
fn retain<T>() {
    use std::ptr::drop_in_place;
    type E = serde_json::Error;
    black_box(drop_in_place::<Result<T, E>> as *const ());
    black_box(drop_in_place::<Vec<Result<T, E>>> as *const ());
    black_box(drop_in_place::<E> as *const ());
}

fn main() {
    retain::<Pair>();
    retain::<Never>();
    let text = black_box("");
    let _ = black_box(serde_json::from_str::<Never>(text));
    let _ = black_box(serde_json::from_str::<Vec<Never>>(text));
    let _ = black_box(serde_json::from_str::<Pair>(text));
    let _ = black_box(serde_json::from_str::<Vec<Pair>>(text));
    let _ = black_box(serde_json::from_str::<Leverage>(text));
    let _ = black_box(serde_json::from_str::<Vec<Leverage>>(text));
}
