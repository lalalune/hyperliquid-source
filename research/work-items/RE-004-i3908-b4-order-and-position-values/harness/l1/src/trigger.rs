#![forbid(unsafe_code)]
//! Conversion of a wire order type, with its trigger price checked against the
//! asset's price precision.

use std::hint::black_box;
use std::num::NonZeroU64;

use crate::err::L1Err;

/// Perp asset row (32 B).
#[repr(C)]
pub struct PerpInfo {
    pub name: String,    // +0x00
    pub word18: u32,     // +0x18
    pub byte1c: u8,      // +0x1c
    pub sz_decimals: u8, // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub pdi: usize, // +0x50
}

impl PerpMeta {
    fn info(&self, asset: usize) -> &PerpInfo {
        let (pdi, index) = (asset / 10_000, asset % 10_000);
        (if pdi == self.pdi { self.infos.get(index) } else { None }).unwrap()
    }

    fn px_decimals(&self, asset: usize) -> u8 {
        6 - self.info(asset).sz_decimals
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Tif {
    A = 0,
    B = 1,
    C = 2,
}

#[derive(Clone, Copy)]
pub enum Tpsl {
    A,
    B,
}

#[derive(Clone, Copy)]
pub struct WireTrigger {
    pub is_market: bool,
    pub px: u64,
    pub tpsl: Tpsl,
}

#[derive(Clone, Copy)]
pub enum WireOrderType {
    Limit(Tif),
    Trigger(WireTrigger),
}

#[derive(Clone, Copy)]
pub struct Trigger {
    pub is_market: bool,
    pub px: NonZeroU64,
    pub tpsl: Tpsl,
}

#[derive(Clone, Copy)]
pub enum OrderType {
    Limit(Tif),
    Trigger(Trigger),
}

/// 8-decimal wire price to ticks of `decimals` places; `None` unless exact and
/// non-zero.
fn px_from_wire(px: u64, decimals: u8) -> Option<NonZeroU64> {
    let unit = 10u64.checked_pow((8 - decimals) as u32)?;
    let (ticks, rest) = (px / unit, px % unit);
    if ticks == 0 || rest != 0 {
        return None;
    }
    NonZeroU64::new(ticks)
}

/// Target `0x25da0b0` (330 B).
#[inline(never)]
pub(crate) fn order_type_from_wire_25da0b0(
    wire: &WireOrderType,
    asset: usize,
    meta: &PerpMeta,
) -> Result<OrderType, L1Err> {
    Ok(match wire {
        WireOrderType::Limit(tif) => OrderType::Limit(*tif),
        WireOrderType::Trigger(trigger) => {
            let WireTrigger { is_market, px, tpsl } = *trigger;
            let px = px_from_wire(px, meta.px_decimals(asset)).ok_or_else(|| L1Err::BadPx)?;
            OrderType::Trigger(Trigger { is_market, px, tpsl })
        }
    })
}

#[inline(never)]
pub fn anchor() {
    black_box(order_type_from_wire_25da0b0 as fn(&WireOrderType, usize, &PerpMeta) -> Result<OrderType, L1Err>);
}
