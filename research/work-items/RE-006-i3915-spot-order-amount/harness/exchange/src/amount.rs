//! What one spot order costs in the token that pays for it.
use crate::state::State;
use l1::error::Error;
use l1::qtys::{Sz, Wei};

/// `rate` is in units of 1e-8.
#[inline(never)]
pub fn spot(rate: u32, pair: usize, px: u64, sz: Sz, state: &State) -> Result<Wei, Error> {
    let token = state.token.ok_or(Error::NoToken)?;
    let token_px = state.meta.px(token);
    let ntl = sz.ntl(px).ok_or(Error::NoAmount)?;
    let ntl = ntl.spot_to_spot().ok_or(Error::Overflow)?;
    let wei = state.meta.ntl_to_wei(state.meta.quote(pair), ntl);
    let Some(cost) = state.meta.convert_up(wei, token, token_px).and_then(|v| v.scale_up(rate as f64 / 1e8)) else {
        return Err(Error::BadScale);
    };
    Ok(cost)
}
