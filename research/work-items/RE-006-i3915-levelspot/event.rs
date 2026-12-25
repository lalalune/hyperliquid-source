// SPDX-License-Identifier: MIT
//! #115 RE-006. Row and linked-data projections following the orderbook
//! row packets. Only the cancellation payload is constructed here.
#![allow(dead_code)]
pub struct Coin(String);
pub type User = [u8; 20];
pub struct Row {
    pub coin: Coin,
    pub side: bool,
    pub price: f64,
    pub amount: f64,
    pub id: u64,
    pub time: u64,
    pub trigger: String,
    pub active: bool,
    pub px: f64,
    pub children: Vec<Row>,
    pub position: bool,
    pub reduce: bool,
    pub name: String,
    pub orig: f64,
    pub tif: u8,
    pub cloid: Option<[u8; 16]>,
}
#[derive(Clone, Copy)]
pub struct Clock(i32, u32, u32);
#[derive(Clone)]
pub struct Linked {
    pub user: User,
    pub w18: u64,
    pub legs: Vec<[u64; 4]>,
}
#[repr(C)]
pub struct Cancellation {
    pub row: Row,
    pub linked: Option<Linked>,
    pub clock: Clock,
    pub user: User,
    pub reason: u8,
}
// The other arms constrain the niche and stride. Their full layouts are open.
pub enum Change {
    Live(Row, Option<Linked>, [u64; 8]),
    Cancel(Cancellation),
}
#[repr(C, u64)]
pub enum Event {
    Change(Change) = 3,
    Opaque([u64; 88]) = 10,
}
pub type Journal = Vec<Event>;

// Keep this monomorphization available to the archive's ThinLTO pass.
#[inline(never)]
pub fn push(v: &mut Journal, e: Event) {
    v.push(e)
}
