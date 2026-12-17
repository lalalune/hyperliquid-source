#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::{Deserialize, Deserializer};
use serde_json::de::{SliceRead, StrRead};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Deserialize, Clone, Copy)]
pub enum DisabledState { Na, UserDisabled, ValidatorDisabled, #[serde(rename = "m")] M }
/// Name inferred; the variant names are captured.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum TradingMode { Disabled, ReduceOnly, Enabled }
/// Name inferred; the variant names are captured.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum ShortMode { E, X, D }
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }

#[inline(never)]
fn pin<'de, T: Deserialize<'de>, D: Deserializer<'de>>() {
    let f: fn(D) -> Result<T, D::Error> = <T as Deserialize<'de>>::deserialize::<D>;
    core::hint::black_box(f);
}
#[inline(never)]
fn all<T: for<'a> Deserialize<'a>>() {
    pin::<T, &mut serde_json::Deserializer<SliceRead<'_>>>();
    pin::<T, &mut serde_json::Deserializer<StrRead<'_>>>();
}
fn main() {
    if std::env::args().len() < 2 { return; }
    all::<DisabledState>();
    all::<TradingMode>();
    all::<ShortMode>();
    all::<StarAction>();
}
