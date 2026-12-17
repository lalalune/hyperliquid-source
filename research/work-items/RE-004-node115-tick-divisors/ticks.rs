//! RE-004 #3908. Perpetual and spot tick projections for static comparison.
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

#[unsafe(no_mangle)]
#[inline(never)]
pub fn perp_divisor(meta: &Perp, asset: usize, px: u64) -> NonZeroU64 {
    let scale = scale(px);
    let row = if asset / 10_000 == meta.pdi {
        meta.rows.get(asset % 10_000)
    } else {
        None
    };
    let size = row.unwrap().decimals;
    // The fast path proves the subtraction safe. Overflow checks trap invalid precision.
    let digits = if size < 7 {
        6u8.wrapping_sub(size)
    } else {
        6 - size
    };
    let step = 10u64
        .checked_pow(digits as u32)
        .map_or(scale, |cap| scale.min(cap));
    NonZeroU64::new(step).unwrap()
}
#[repr(C)]
pub struct Spot {
    pairs: Vec<[u64; 4]>,
    tokens: Vec<[u8; 344]>,
}
unsafe extern "Rust" {
    fn tick(meta: &Spot, pair: usize) -> u64;
}
#[unsafe(no_mangle)]
#[inline(never)]
/// # Safety
/// The enclosing allocation must satisfy the external fixed-tick lookup layout.
pub unsafe fn spot_divisor(meta: &Spot, pair: usize, px: u64) -> u64 {
    let fixed = unsafe { tick(meta, pair) };
    if fixed != 0 {
        return fixed;
    }
    let scale = scale(px);
    let pairs = &meta.pairs;
    let entry = &pairs[pair];
    let tokens = &meta.tokens[..];
    let indices = *entry;
    let token = |id: u64| tokens.get(id as usize).unwrap();
    let digits = token(indices[1])[73] - token(indices[0])[72];
    if let Some(cap) = 10u64.checked_pow(digits.into()) {
        scale.min(cap)
    } else {
        scale
    }
}
#[inline(always)]
fn scale(px: u64) -> u64 {
    if px < 100_000 {
        1
    } else if px < 1_000_000 {
        10
    } else {
        let mut scale = 100u64;
        let mut n = px / 100;
        loop {
            if scale == 100_000_000_000_000 {
                break if px < 10_000_000_000_000_000_000 {
                    scale
                } else {
                    scale * 10
                };
            }
            if !(n >= 100_000) {
                break scale;
            }
            n /= 10;
            scale *= 10;
        }
    }
}
