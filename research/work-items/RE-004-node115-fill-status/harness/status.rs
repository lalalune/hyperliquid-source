// SPDX-License-Identifier: MIT
//! Model of node 115 0x5a22c10 (perp) and 0x5a22910 (spot): order status from the fills of one order. Names are inferred.
use l1::fills::{perp_total, spot_total, PerpRow, SpotRow};
use l1::perp_meta::PerpMeta;
use l1::spot_meta::SpotMeta;
use std::hint::black_box;

type Cloid = [u8; 16];

#[repr(C)]
pub struct OrderFills<Row> {
    pub rows: Vec<Row>,
    pub between: [u64; 4],
    pub oid: u64,
    pub cloid: Option<Cloid>,
}
pub enum Status {
    Filled { total_sz: f64, avg_px: f64, oid: u64, cloid: Option<Cloid> },
    Resting { oid: u64, cloid: Option<Cloid> },
}

#[unsafe(no_mangle)]
pub fn perp_status(order: &OrderFills<PerpRow>, meta: &PerpMeta) -> Status {
    let (oid, cloid) = (order.oid, order.cloid);
    match perp_total(&order.rows) {
        Some(t) => {
            let avg_px = meta.price(t.asset, t.price.get());
            let total_sz = meta.size(t.asset, t.size.0);
            Status::Filled { total_sz, avg_px, oid, cloid }
        }
        None => Status::Resting { oid, cloid },
    }
}

#[unsafe(no_mangle)]
pub fn spot_status(order: &OrderFills<SpotRow>, meta: &SpotMeta) -> Status {
    let (oid, cloid) = (order.oid, order.cloid);
    match spot_total(&order.rows) {
        Some(t) => {
            let avg_px = meta.price(t.asset, t.price.get());
            let total_sz = meta.size(t.asset, t.size.0);
            Status::Filled { total_sz, avg_px, oid, cloid }
        }
        None => Status::Resting { oid, cloid },
    }
}

fn main() {
    black_box(perp_status as fn(&_, &_) -> _);
    black_box(spot_status as fn(&_, &_) -> _);
}
