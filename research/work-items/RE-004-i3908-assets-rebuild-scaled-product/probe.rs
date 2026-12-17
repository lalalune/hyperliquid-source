// MIT. Native-layout adapter for the owned arithmetic kernel. Opaque fields
// are padding, not a claim to recover complete metadata structures.
#[path = "../../../src/node115-assets/src/scaled_product.rs"]
mod kernel;
use core::num::NonZeroU64;
#[repr(C)]
pub struct Token {
    pub opaque: [u64; 9],
    pub size: u8,
    pub wei: u8,
    pub tail: [u8; 0x158 - 0x4a],
}
impl Token {
    fn factor(&self) -> Option<NonZeroU64> {
        let exponent = self.wei.checked_sub(self.size)?;
        NonZeroU64::new(10).unwrap().checked_pow(exponent.into())
    }
}
#[repr(C)]
pub struct Meta {
    pub pairs: Vec<[usize; 4]>,
    pub tokens: Vec<Token>,
}
#[unsafe(no_mangle)]
pub fn scaled_product(a: u64, b: u64, pair: usize, meta: &Meta) -> u64 {
    let token = meta.tokens.get(meta.pairs[pair][1]).unwrap();
    let divisor = token.factor().unwrap();
    kernel::scaled_product(a, b, divisor)
}
