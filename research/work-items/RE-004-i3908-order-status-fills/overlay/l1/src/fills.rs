//! The two summaries. The numbers come from another module, so they are joined with the text at link time.
use crate::aggregate::{Row, aggregate};
use crate::perp_meta::PerpMeta;
use crate::powers::size_pow10;
use crate::qtys::Sa;
use crate::spot_meta::SpotMeta;
use crate::{perp_fill, spot_fill};

/// Entry `i` is 10^i, built by repeated multiplication, for every `u8`.
static POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};

#[inline]
pub(crate) fn pow10(decimals: u8) -> f64 {
    POW10[decimals as usize]
}

#[repr(C)]
pub struct Fills<const N: usize> {
    pub rows: Vec<Row<N>>,
    pub pad: [u64; 4],
    pub oid: u64,
    pub coin: [u8; 17],
}

#[derive(Clone, Copy)]
pub struct Tail {
    pub px: f64,
    pub oid: u64,
}

pub enum Summary {
    Filled { tail: Tail, coin: [u8; 17], sz: f64 },
    Unfilled { coin: [u8; 17], oid: u64 },
}

/// Total size, its decimals and the price; the order id if there is no total.
pub type Numbers = Result<(Sa, u8, f64), u64>;

#[inline(never)]
pub fn perp(fills: &Fills<73>, meta: &PerpMeta) -> Summary {
    let coin = fills.coin;
    let oid = fills.oid;
    match perp_fill::numbers(aggregate(&fills.rows), meta, oid) {
        Ok((size, decimals, px)) => {
            let sz = size.0 as f64 / size_pow10(decimals);
            Summary::Filled { tail: Tail { px, oid }, coin, sz }
        }
        Err(oid) => Summary::Unfilled { coin, oid },
    }
}

#[inline(never)]
pub fn spot(fills: &Fills<75>, meta: &SpotMeta) -> Summary {
    let coin = fills.coin;
    let oid = fills.oid;
    match spot_fill::numbers(aggregate(&fills.rows), meta, oid) {
        Ok((size, decimals, px)) => {
            let sz = size.0 as f64 / size_pow10(decimals);
            Summary::Filled { tail: Tail { px, oid }, coin, sz }
        }
        Err(oid) => Summary::Unfilled { coin, oid },
    }
}
