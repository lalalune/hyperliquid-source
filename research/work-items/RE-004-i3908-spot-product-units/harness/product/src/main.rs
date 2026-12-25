//! Price units from the product of two floats at a token's first pair quoted in token 0
//! (node #115, 0x369f730). Names are inferred. Static reconstruction. MIT.
use rust_decimal::Decimal;
use units::{from_float, scale, Failure};

#[repr(C)]
struct Token {
    prefix: [usize; 9],
    size: u8,
    wei: u8,
    gap: [u8; 6],
    spots: Vec<usize>,
    tail: [u8; 240],
}
#[repr(C)]
struct Spot {
    base: usize,
    quote: usize,
    tail: [u64; 2],
}
#[repr(C)]
pub struct Meta {
    spots: Vec<Spot>,
    tokens: Vec<Token>,
}

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

impl Meta {
    /// First pair of the token whose quote is token 0.
    #[inline]
    fn main_spot(&self, token: usize) -> Option<usize> {
        self.token(token).spots.iter().copied().find(|&s| self.spot(s).quote == 0)
    }
    /// The decimal is taken by value: node #115 keeps a second copy of it on the stack.
    #[inline]
    fn units(&self, token: usize, value: Decimal) -> Option<u64> {
        let spot = self.main_spot(token)?;
        scale(&value, 2, self.digits(self.spot(spot))).ok()
    }
}

/// 0 when the product is not a decimal, the token has no such pair, or scaling is refused.
#[unsafe(no_mangle)]
pub fn product_units(token: usize, meta: &Meta, a: f64, b: f64) -> u64 {
    let Some(value) = from_float(a * b).ok() else { return 0 };
    meta.units(token, value).unwrap_or(0)
}

fn main() {
    std::hint::black_box(units::succeeded as fn(Result<(), Failure>) -> bool);
    std::hint::black_box(product_units as fn(usize, &Meta, f64, f64) -> u64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    fn meta() -> Meta {
        let token = |size, wei, spots| Token { prefix: [0; 9], size, wei, gap: [0; 6], spots, tail: [0; 240] };
        let spot = |base, quote| Spot { base, quote, tail: [0; 2] };
        Meta {
            spots: vec![spot(1, 2), spot(1, 0), spot(9, 0)],
            tokens: vec![token(2, 8, vec![]), token(5, 5, vec![0, 1]), token(1, 1, vec![0]), token(0, 0, vec![7]), token(0, 0, vec![2])],
        }
    }
    #[test]
    fn layout() {
        assert_eq!((size_of::<Token>(), size_of::<Spot>()), (0x158, 32));
        assert_eq!((offset_of!(Token, size), offset_of!(Token, wei), offset_of!(Token, spots)), (0x48, 0x49, 0x50));
        assert_eq!((offset_of!(Meta, spots), offset_of!(Meta, tokens)), (0, 24));
    }
    #[test]
    fn scales_at_quote_wei_minus_base_size() {
        assert_eq!(product_units(1, &meta(), 1.5, 2.0), 3000);
        assert_eq!(product_units(1, &meta(), 0.0005, 1.0), 0); // half to even
        assert_eq!(product_units(1, &meta(), 0.0015, 1.0), 2);
        assert_eq!(product_units(1, &meta(), 0.0, 5.0), 0);
    }
    #[test]
    fn refusals_are_zero() {
        for x in [f64::NAN, f64::INFINITY, f64::MAX] {
            assert_eq!(product_units(1, &meta(), x, 1.0), 0);
            assert_eq!(product_units(99, &meta(), x, 1.0), 0); // float check precedes the token lookup
        }
        assert_eq!(product_units(1, &meta(), -1.0, 1.0), 0);
        assert_eq!(product_units(1, &meta(), 1e17, 1.0), 0);
        assert_eq!(product_units(2, &meta(), 1.0, 1.0), 0); // no pair quoted in token 0
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        product_units(99, &meta(), 1.0, 1.0);
    }
    #[test]
    #[should_panic]
    fn unknown_pair() {
        product_units(3, &meta(), 1.0, 1.0);
    }
    #[test]
    #[should_panic]
    fn unknown_base() {
        product_units(4, &meta(), 1.0, 1.0);
    }
}
