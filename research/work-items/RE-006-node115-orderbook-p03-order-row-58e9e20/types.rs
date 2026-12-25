// SPDX-License-Identifier: MIT
//! RE-006 #3915, node 115: layout projections used by the conversion pair 0x58e9e20 / 0x58ea8d0, as an upstream crate.
#![allow(dead_code)]
pub use time::*;

pub type User = [u8; 20];
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
impl Clone for Linked { fn clone(&self) -> Self { Linked { w18: self.w18, user: self.user, legs: copy(&self.legs) } } }

pub enum Group { None, Peer(u64), Other(u64) }
#[repr(C)]
pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
pub enum Kind { Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit, VaultClose, SpotDustConversion, BorrowLiquidation, TwapSlice(u64), TrailingStopMarket }
#[repr(C)]
pub struct Terms {
    pub lots: Option<u64>, pub links: Links, pub kind: Kind, pub linked: Option<Linked>,
    pub limit_px: u64, pub time: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: bool,
}
pub struct Resting { pub head: (Option<u64>, Option<u64>), pub untriggered: bool, pub sz: u64, pub orig: u64, pub priority: Option<u32>, pub user: User, pub tif: Tif, pub terms: Terms, pub id: u64 }
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)]
pub struct Trigger { pub px: u64, pub is_market: bool, pub tpsl: Tpsl }
pub enum OrderType { Limit(Tif), Trigger(Trigger) }
#[repr(C)]
pub struct Pending { pub terms: Terms, pub trigger: Trigger }
pub type Child = [u64; 9];
pub struct Meta(pub [u64; 8]);
#[repr(C)]
pub struct Entry {
    pub lots: Option<u64>, pub order_type: OrderType, pub limit_px: u64, pub w28: u64, pub side: bool, pub reduce_only: bool,
    pub cloid: Option<[u8; 16]>, pub children: Vec<Child>, pub linked: Option<Linked>, pub meta: &'static Meta, pub id: u64,
    pub time: DateTime, pub user: User,
}
pub struct Coin(pub String);
pub struct Row {
    pub coin: Coin, pub side: bool, pub price: f64, pub amount: f64, pub id: u64, pub time: u64, pub trigger: String, pub active: bool, pub px: f64,
    pub children: Vec<Row>, pub position: bool, pub reduce: bool, pub name: String, pub orig: f64, pub tif: u8, pub cloid: Option<[u8; 16]>,
}
pub fn copy(s: &[[u64; 4]]) -> Vec<[u64; 4]> { s.to_vec() }
