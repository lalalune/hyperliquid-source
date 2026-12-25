//! MessagePack readers of `L1Map`, instantiated for the row types whose readers are compared.
#![forbid(unsafe_code)]
mod map;
mod read;
mod rows;
use map::L1Map;
use serde::Deserialize;
use std::{hint::black_box, net::Ipv4Addr};

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}
/// Stand-in for the value of the map keyed by address: a text and a number.
#[derive(Deserialize)]
pub struct Named {
    pub text: String,
    pub count: u64,
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Spot(pub u64);
#[derive(Deserialize)]
pub struct Range {
    pub order_sz: u64,
    pub points: Vec<(u64, u64, u64)>,
}
/// A value as it arrives, before any check.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);

fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    let _ = black_box(rmp_serde::from_slice::<T>(b));
}
pub fn all(b: &[u8]) {
    read::<L1Map<NodeIp, u64>>(b);
    read::<L1Map<Ipv4Addr, Named>>(b);
    // The other maps are not compared; they decide which code shares a codegen unit.
    read::<L1Map<Unvalidated<String>, Unvalidated<u32>>>(b);
    read::<L1Map<Unvalidated<String>, Unvalidated<u64>>>(b);
    read::<L1Map<Spot, Option<Range>>>(b);
}
