use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Levels {
    pub coin: String,
    pub orders: SideMap<Order>,
    pub fills: SideMap<Fill>,
    pub kinds: OracleKindMap<Order>,
    pub time: u64,
}
#[derive(Serialize, Default)]
pub struct Order {
    pub t: u64,
    pub p: String,
}
#[derive(Serialize, Default)]
pub struct Fill {
    pub b: u64,
    pub s: u64,
}
