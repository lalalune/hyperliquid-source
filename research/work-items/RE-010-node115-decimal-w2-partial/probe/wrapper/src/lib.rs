//! Independent Rust source-shape probe for node #115 w2; not byte-equivalent.
use l1_shared_decimal_w2_dep::{scale_core, Dec16, Err112};

#[inline(never)]
pub fn decimal_scaler_w2(dec: &Dec16, digits: u8) -> Result<u64, Err112> {
    scale_core(dec, 2, digits)
        .map_err(|_| Err112::V173)
        .and_then(|v| {
            std::num::NonZeroU64::new(v)
                .ok_or(Err112::V173)
                .map(std::num::NonZeroU64::get)
        })
}
