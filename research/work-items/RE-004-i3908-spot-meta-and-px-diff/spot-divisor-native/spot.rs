//! RE-004 #3908. Independent spot divisor, linked to the reconstructed tick lookup.
use metadata::{Meta, tick};

fn ladder(px: u64) -> u64 {
    let mut scale = 1;
    for _ in 0..15 {
        if px < scale * 100_000 {
            break;
        }
        scale *= 10;
    }
    scale
}

/// # Safety
/// The table in meta must meet the allocation and termination contract of tick.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe fn spot(meta: &Meta, pair: usize, px: u64) -> u64 {
    let fixed = unsafe { tick(meta, pair) };
    if fixed != 0 {
        return fixed;
    }
    let scale = ladder(px);
    let indices = &meta.pairs[pair];
    let token = |id: u64| meta.tokens.get(id as usize).unwrap();
    let digits = token(indices[1])[73] - token(indices[0])[72];
    10u64
        .checked_pow(digits.into())
        .map_or(scale, |cap| scale.min(cap))
}
