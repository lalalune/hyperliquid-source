//! Field names, order, skips and offsets are read from node 115; type names are inferred.
use node115_alt_trading_action_serialize::types::{is_default, Address};
use serde::{Serialize, Serializer};
use crate::side::Side;
use std::marker::PhantomData;
use std::num::NonZeroU64;

#[derive(Serialize)]
#[serde(bound = "")]
pub struct TwapSpec<M> {
    #[serde(rename = "r", skip_serializing_if = "is_default")]
    pub reduce_only: bool,
    #[serde(rename = "R", skip_serializing_if = "is_default")]
    pub randomize: bool,
    #[serde(rename = "a")]
    pub asset: Asset,
    #[serde(rename = "s")]
    pub side: Side,
    #[serde(rename = "z")]
    pub size: Quantity,
    #[serde(rename = "d")]
    pub duration: Duration,
    #[serde(rename = "sp")]
    pub slice_px: Option<NonZeroU64>,
    #[serde(skip)]
    pub market: PhantomData<M>,
}
#[derive(Serialize)]
#[serde(bound = "")]
pub struct TwapInner<M> {
    #[serde(rename = "a", skip_serializing_if = "is_default")]
    pub above: bool,
    #[serde(rename = "p")]
    pub px: Px,
    #[serde(skip)]
    pub market: PhantomData<M>,
}
#[derive(Serialize)]
#[serde(bound = "")]
pub struct TwapOrder<M> {
    #[serde(rename = "u")]
    pub user: Address,
    #[serde(rename = "t")]
    pub trigger: TwapInner<M>,
    #[serde(rename = "s")]
    pub spec: TwapSpec<M>,
    #[serde(rename = "T")]
    pub time: u64,
}
pub struct Perp;
pub struct Spot;

#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Serialize)]
pub struct Notional(pub u64);
#[derive(Serialize)]
pub struct Size(pub u64);

#[derive(Serialize)]
#[serde(bound = "")]
pub struct TwapState<M> {
    #[serde(rename = "u")]
    pub user: Address,
    #[serde(rename = "s")]
    pub spec: TwapSpec<M>,
    #[serde(rename = "t")]
    pub slices: usize,
    #[serde(rename = "n")]
    pub next: Time,
    #[serde(rename = "e")]
    pub executed: Executed,
    #[serde(rename = "E")]
    pub executed_ntl: Notional,
    #[serde(rename = "S")]
    pub executed_sz: Size,
}

#[derive(Serialize)]
pub struct Px(pub u64);
#[derive(Serialize)]
pub struct Executed(pub u64);
#[derive(Serialize)]
pub struct Asset(pub u64);
#[derive(Serialize)]
pub struct Quantity(pub u64);
#[derive(Serialize)]
pub struct Duration(pub f64);
