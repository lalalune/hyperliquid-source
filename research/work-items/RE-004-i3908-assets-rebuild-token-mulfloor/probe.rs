// MIT. Compiler adapter; only the observed token fields have meaning.
#[path = "../../../src/node115-assets/src/scaled_product.rs"]
#[allow(dead_code)]
mod kernel;
use core::num::NonZeroU64;
#[repr(C)]
pub struct Token {
    pub opaque: [u64; 9], pub size: u8, pub wei: u8,
    pub tail: [u8; 0x158 - 0x4a],
}
impl Token {
    fn factor(&self) -> Option<NonZeroU64> {
        let n = self.wei.checked_sub(self.size)?;
        NonZeroU64::new(10).unwrap().checked_pow(n.into())
    }
}
#[repr(C)]
pub struct Meta { pub opaque: [u64; 3], pub tokens: Vec<Token> }
#[unsafe(no_mangle)]
pub fn token_mul_floor(a: u64, token: usize, b: u64, meta: &Meta) -> (u64, u64) {
    let divisor = if token == 0 { NonZeroU64::new(1).unwrap() } else {
        let row = meta.tokens.get(token).unwrap();
        row.factor().unwrap()
    };
    kernel::token_mul_floor(a, b, divisor)
}
