#![forbid(unsafe_code)]
//! Order row writer, node #115 0x3be5030.
//!
//! asset u32 | price u64 | size u64 | flags | trigger price u64 (triggers only) | cloid (when present), big-endian.
//! flags: is_buy, reduce_only << 1, order type code << 2, cloid present << 6.
use wire::{OrderType, Row};

#[inline(never)]
pub fn encode(row: &Row) -> Vec<u8> {
    // The order of these reads is the order of the node's loads.
    let order_type = row.order_type;
    let is_buy = row.is_buy;
    let px = row.px;
    let reduce_only = row.reduce_only;
    let cloid = row.cloid;
    let asset = row.asset;
    let sz = row.sz;
    let (code, trigger_px) = order_type.wire();
    let mut v = [asset.to_be_bytes().to_vec(), px.to_be_bytes().to_vec(), sz.to_be_bytes().to_vec()].concat();
    let mut flags = is_buy as u8 | (reduce_only as u8) << 1 | code << 2;
    if cloid.is_some() {
        flags |= 1 << 6;
    }
    v.push(flags);
    if let OrderType::Trigger(_) = order_type {
        v.extend(trigger_px.to_be_bytes());
    }
    if let Some(c) = cloid {
        v.extend(c);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{Limit, Tif, Tpsl, Trigger};

    #[test]
    fn rows() {
        let row = |order_type, is_buy, reduce_only, cloid| encode(&Row { order_type, px: 2, sz: 3, asset: 1, cloid, is_buy, reduce_only });
        let head = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3];
        for (tif, code) in [(Tif::Alo, 1), (Tif::Gtc, 2), (Tif::Ioc, 3), (Tif::FrontendMarket, 8), (Tif::LiquidationMarket, 9)] {
            assert_eq!(row(OrderType::Limit(Limit { tif }), true, false, None), [&head[..], &[code << 2 | 1]].concat());
        }
        for (tpsl, is_market, code) in [(Tpsl::Tp, true, 4), (Tpsl::Tp, false, 5), (Tpsl::Sl, true, 6), (Tpsl::Sl, false, 7)] {
            let got = row(OrderType::Trigger(Trigger { trigger_px: 9, is_market, tpsl }), false, true, Some([7; 16]));
            assert_eq!(got, [&head[..], &[0x40 | code << 2 | 2, 0, 0, 0, 0, 0, 0, 0, 9], &[7; 16]].concat());
        }
    }
}
