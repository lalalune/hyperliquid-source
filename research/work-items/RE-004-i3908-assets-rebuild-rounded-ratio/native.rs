//! MIT. Independently authored native-layout comparison for #115 0x4217e60.
#![forbid(unsafe_code)]
use std::num::NonZeroU64;
#[repr(C)]
pub struct TokenRow { pub prefix: [u64;9], pub size: u8, pub wei: u8, pub tail: [u8;270] }
#[repr(C)]
pub struct Meta { pub pairs: Vec<[u64;4]>, pub tokens: Vec<TokenRow> }
impl TokenRow {
    fn scale(&self) -> Option<NonZeroU64> {
        let exponent = self.wei.checked_sub(self.size)?;
        NonZeroU64::new(10).unwrap().checked_pow(exponent.into())
    }
}
#[inline(never)]
pub fn rounded_ratio(amount:u64, token:usize, divisor:NonZeroU64, up:bool, meta:&Meta) -> Option<u64> {
    let scale = meta.tokens.get(token).unwrap().scale().unwrap();
    let product = u128::from(amount) * u128::from(scale.get());
    let divisor = u128::from(divisor.get());
    let value = if up { product.div_ceil(divisor) } else { product / divisor };
    u64::try_from(value).ok()
}
