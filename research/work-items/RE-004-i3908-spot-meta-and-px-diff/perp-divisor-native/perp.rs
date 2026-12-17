//! Independent layout projection for the perpetual price tick, RE-004 #3908.
use std::num::NonZeroU64;

#[repr(C)]
#[derive(Clone)]
pub struct Row {
    prefix: [u8; 29],
    decimals: u8,
    tail: [u8; 2],
}

#[repr(C)]
pub struct Perp {
    rows: Vec<Row>,
    unknown: [u64; 7],
    pdi: usize,
}

impl Perp {
    pub fn fixture(pdi: usize, index: usize, decimals: u8) -> Self {
        let mut rows = vec![
            Row {
                prefix: [0; 29],
                decimals: 255,
                tail: [0; 2]
            };
            index + 1
        ];
        rows[index].decimals = decimals;
        Self {
            rows,
            unknown: [0; 7],
            pdi,
        }
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn perp(meta: &Perp, asset: usize, px: u64) -> NonZeroU64 {
    let mut scale = 1;
    for _ in 0..15 {
        if px < scale * 100_000 {
            break;
        }
        scale *= 10;
    }
    let row = if asset / 10_000 == meta.pdi {
        meta.rows.get(asset % 10_000)
    } else {
        None
    };
    let size = row.unwrap().decimals;
    let digits = 6 - size;
    let step = 10u64
        .checked_pow(digits.into())
        .map_or(scale, |cap| scale.min(cap));
    NonZeroU64::new(step).unwrap()
}
