//! One order row, 0x3be5340. The source is that of RE-010-node115-agy-wire-compact-decoders; here it is a
//! module of its own, so a codegen unit of its own: a direct call, and no length known from the caller.
use wire_error::Error;

#[derive(Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Clone, Copy)]
pub enum Tpsl { Tp, Sl }
#[derive(Clone, Copy)]
pub struct Trigger { pub is_market: bool, pub trigger_px: u64, pub tpsl: Tpsl }
#[derive(Clone, Copy)]
pub enum OrderType { Limit { tif: Tif }, Trigger(Trigger) }

pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<[u8; 16]>,
}

#[inline(always)]
fn checked_u64(v: u64) -> Option<u64> {
    if v < i64::MAX as u64 { Some(v) } else { None }
}

#[inline(never)]
fn bytes_err(b: &[u8]) -> Error { Error::V134(b.to_vec()) }

#[inline(never)]
pub(crate) fn decode_order(bytes: &[u8]) -> Result<Order, Error> {
    let err = || Error::V134(bytes.to_vec());
    let (&asset_bytes, rest) = bytes.split_first_chunk::<4>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&limit_px_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&sz_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let (&flags, rest) = rest.split_first().ok_or_else(|| Error::V134(bytes.to_vec()))?;
    let asset = u32::from_be_bytes(asset_bytes);

    let (trigger_px, rest) = match rest.len() {
        0 | 16 => (None, rest),
        8 | 24 => {
            let (tpx_bytes, rest) = rest.split_first_chunk::<8>().ok_or_else(err)?;
            (Some(checked_u64(u64::from_be_bytes(*tpx_bytes)).ok_or(Error::V105)?), rest)
        }
        _ => return Err(bytes_err(bytes)),
    };
    let cloid = if rest.is_empty() {
        None
    } else {
        let (&c, rest) = rest.split_first_chunk::<16>().ok_or_else(err)?;
        if !rest.is_empty() {
            return Err(bytes_err(bytes));
        }
        Some(c)
    };

    let limit_px = checked_u64(u64::from_be_bytes(limit_px_bytes)).ok_or(Error::V105)?;
    let sz = checked_u64(u64::from_be_bytes(sz_bytes)).ok_or(Error::V106)?;
    let order_type_bits = (flags >> 2) & 0xf;
    let tpx_val = trigger_px.unwrap_or(0);
    let order_type = match order_type_bits {
        1 => OrderType::Limit { tif: Tif::Alo },
        2 => OrderType::Limit { tif: Tif::Gtc },
        3 => OrderType::Limit { tif: Tif::Ioc },
        4 => OrderType::Trigger(Trigger { is_market: true, trigger_px: tpx_val, tpsl: Tpsl::Tp }),
        5 => OrderType::Trigger(Trigger { is_market: false, trigger_px: tpx_val, tpsl: Tpsl::Tp }),
        6 => OrderType::Trigger(Trigger { is_market: true, trigger_px: tpx_val, tpsl: Tpsl::Sl }),
        7 => OrderType::Trigger(Trigger { is_market: false, trigger_px: tpx_val, tpsl: Tpsl::Sl }),
        8 => OrderType::Limit { tif: Tif::FrontendMarket },
        9 => OrderType::Limit { tif: Tif::LiquidationMarket },
        x => return Err(Error::V136(x)),
    };
    let expect_trigger = matches!(order_type, OrderType::Trigger(_));
    let has_cloid = ((flags >> 6) & 1) != 0;
    if trigger_px.is_some() != expect_trigger || has_cloid != cloid.is_some() {
        return Err(Error::V135(bytes.to_vec()));
    }

    let is_buy = (flags & 1) != 0;
    let reduce_only = ((flags >> 1) & 1) != 0;
    Ok(Order { asset, is_buy, limit_px, sz, reduce_only, order_type, cloid })
}
