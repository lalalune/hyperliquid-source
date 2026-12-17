//! Trigger-price rescaling against the perp price grid (`perp_meta.rs:163/287`).
//!
//! Target `0x25da0b0..0x25da1fa` (330 B). Observed: a 16-byte order-type value
//! whose byte at +0x09 is 0/1 for the priced variant (`u64` at +0x00, byte at
//! +0x08) and 2 for a one-byte variant (byte at +0x00) is converted to a value
//! of the same shape with the price divided by `10^(8 - px_decimals)`, where
//! `px_decimals = 6 - sz_decimals` of the asset's universe row; a zero
//! quotient, a remainder or an unrepresentable unit give error tag 0x69. The
//! one-byte variant is rebuilt from its byte alone (the target does not copy
//! the 16-byte value), which is why input and output are distinct types here.
//! The flag byte is read before the price, hence the declaration order.
//! Type, variant and field names are inferences.
use crate::err::L1Err;
use crate::meta::PerpMeta;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Tif {
    A,
    B,
    C,
}

#[derive(Clone, Copy)]
pub enum Tpsl {
    Tp,
    Sl,
}

/// Priced payload (16 B): price at +0x00, flag at +0x08, two-valued kind at +0x09.
#[derive(Clone, Copy)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

/// Order type: the one-byte variant sits in the `tpsl` niche (value 2 at +0x09).
#[derive(Clone, Copy)]
pub enum OrderType {
    Limit(Tif),
    Trigger(Trigger),
}

/// Wire-side order type with the same 16-byte shape (trigger price in 1e-8 units).
#[derive(Clone, Copy)]
pub struct WireTrigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Clone, Copy)]
pub enum WireOrderType {
    Limit(Tif),
    Trigger(WireTrigger),
}

type R = Result<OrderType, L1Err>;

#[inline(never)]
pub(crate) fn to_grid_order_type(ot: &WireOrderType, asset: usize, meta: &PerpMeta) -> R {
    let out = match *ot {
        WireOrderType::Limit(tif) => OrderType::Limit(tif),
        WireOrderType::Trigger(t) => {
            let unit = match 10_u64.checked_pow(u32::from(8 - meta.px_decimals(asset))) {
                Some(u) => u,
                None => return Err(L1Err::BadPx),
            };
            let q = t.trigger_px / unit;
            if q == 0 || t.trigger_px % unit != 0 {
                return Err(L1Err::BadPx);
            }
            OrderType::Trigger(Trigger { is_market: t.is_market, trigger_px: q, tpsl: t.tpsl })
        }
    };
    Ok(out)
}

#[inline(never)]
pub fn anchor() {
    black_box(to_grid_order_type as fn(&WireOrderType, usize, &PerpMeta) -> R);
}
