// SPDX-License-Identifier: MIT
//! The spot order routing 0x22e7620 (stand-in body) and its types, see RE-007-risk-routes-115.
use crate::spot_meta::SpotMeta;
use errm::Error;
use indexmap::IndexMap;
use std::{hint::black_box, num::NonZeroU64};

pub type User = [u8; 20];

/// A token's bounds for backstop orders: 48-byte map buckets with the bounds at `+0x10` and `+0x18`.
pub struct Bounds {
    pub cap: Option<u64>,
    pub min_px: Option<NonZeroU64>,
    pub max_px: Option<NonZeroU64>,
}

/// The parts of the exchange state that are read here. `PAD` gives the two layouts (`books` at 0x3ad8 or 0x4648).
#[repr(C)]
pub struct Exchange<const PAD: usize> {
    pub prefix: [u8; 0x80],
    pub mids: [u8; 0x10],
    pub spot_meta: SpotMeta,
    pub mid1: [u8; 0x560],
    pub time_constant_s: Option<f64>,
    pub bounds: IndexMap<u64, Bounds>,
    pub mid2: [u8; PAD],
    pub books: [u64; 4],
}

pub enum Tpsl {
    Tp,
    Sl,
}
#[repr(C)]
pub struct Trigger {
    pub px: u64,
    pub market: u8,
    pub tpsl: Tpsl,
    pub rest: [u8; 6],
}
/// 16 bytes; the tag of the limit variant is the third value of byte 9.
pub enum OrderType {
    Trigger(Trigger),
    Limit { tif: u64 },
}
/// The fields are written in declaration order; the layout puts the price before the asset because it has a niche.
pub struct Order {
    pub asset: u64,
    pub is_buy: bool,
    pub limit_px: NonZeroU64,
    pub sz: Option<u64>,
    pub reduce_only: bool,
    pub kind: OrderType,
    pub cloid: Option<[u8; 16]>,
}
pub struct Inputs {
    pub rows: Vec<Order>,
    pub other: Option<Vec<[u64; 4]>>,
    pub tail: [u64; 6],
}
pub enum Extra {
    Absent,
    Other(u64),
    Present(Inputs),
}

pub struct Event(pub [u64; 81]);
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(self.0[0]) == 77 {
            panic!("event");
        }
    }
}
/// 88 bytes. Only the first vector is taken from the node; the other fields give the drop glue some size.
pub struct Receipt {
    pub events: Vec<Event>,
    pub notes: Vec<Vec<u64>>,
    pub text: Option<String>,
    pub rest: [u64; 2],
}

/// A second user of the receipt's drop glue.
#[inline(never)]
pub fn forget(r: Option<Receipt>) -> bool {
    r.is_some()
}

#[inline(never)]
pub(crate) fn route<const N: usize>(mut order: Order, mut user: User, mut extra: Extra, ex: &mut Exchange<N>) -> Result<Receipt, Error> {
    black_box((&mut order, &mut user, &mut extra, &mut *ex));
    if order.asset == black_box(ex.mid2[N - 1] as u64 ^ N as u64) {
        return Err(Error::E200(errm::S::U8));
    }
    black_box(Ok(Receipt { events: Vec::new(), notes: Vec::new(), text: None, rest: [user[3] as u64; 2] }))
}
