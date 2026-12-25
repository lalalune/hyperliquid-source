//! Sum of the fill quantities of one order.
use crate::qtys::{Sa, Sb};
use std::num::NonZeroU64;

/// Asset number, filled size and filled notional of one fill.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Quantity {
    pub id: u64,
    pub size: Sa,
    pub notional: Sb,
}

/// A fill row; `N` words precede the quantity (73 for perps, 75 for spot).
#[repr(C)]
pub struct Row<const N: usize> {
    pub head: [u64; N],
    pub quantity: Quantity,
    pub tail: [u64; 3],
}

pub struct Total {
    pub per: NonZeroU64,
    pub size: Sa,
    pub id: u64,
}

/// Totals with alerting additions; None without rows, for mixed assets, and if the size is zero or above the notional.
#[inline]
pub fn aggregate<const N: usize>(rows: &[Row<N>]) -> Option<Total> {
    let (first, rest) = rows.split_first()?;
    let mut sum = first.quantity;
    let mixed = rest.iter().position(|row| {
        let Quantity { id, size, notional } = row.quantity;
        sum.size = sum.size + size;
        sum.notional = sum.notional + notional;
        id != sum.id
    });
    if mixed.is_some() {
        return None;
    }
    if sum.size.0 > sum.notional.0 || sum.size.0.wrapping_sub(1) >= sum.notional.0 {
        return None;
    }
    let per = NonZeroU64::new(sum.notional.0 / sum.size.0)?;
    Some(Total { per, size: sum.size, id: sum.id })
}
