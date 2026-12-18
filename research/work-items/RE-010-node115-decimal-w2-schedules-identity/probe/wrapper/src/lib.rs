//! Independent Rust source-shape probe for node #115 w2 schedule identity.
//! Concrete error variants and drop glue remain ABI stand-ins.
use l1_shared_decimal_w2_dep::{scale_core, Dec16, Err112};
use std::num::NonZeroU64;

#[inline(never)]
pub fn decimal_scaler_w2(dec: &Dec16, digits: u8) -> Result<u64, Err112> {
    let v = scale_core(dec, 2, digits).map_err(|_| Err112::V173)?;
    let error = Err112::V173;
    if v == 0 {
        return Err(error);
    }
    NonZeroU64::new(v).map(NonZeroU64::get).ok_or(error)
}
