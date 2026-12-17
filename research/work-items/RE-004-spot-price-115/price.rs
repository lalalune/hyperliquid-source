//! Spot price projection at ELF VA 0x3c476a0, node #115.
use rust_decimal::Decimal;
use std::num::NonZeroU64;
use units::{from_float, scale, Failure};

#[repr(C)]
struct Token {
    prefix: [usize; 9],
    size: u8,
    wei: u8,
    tail: [u8; 270],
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

#[unsafe(no_mangle)]
pub fn convert(meta: &Meta, index: usize, price: f64) -> Result<NonZeroU64, Failure> {
    finish(meta, index, from_float(price)?)
}

fn digits(tokens: &[Token], pair: &Spot) -> u8 {
    let token = |i: usize| tokens.get(i).unwrap();
    token(pair.quote).wei - token(pair.base).size
}

fn finish(meta: &Meta, index: usize, value: Decimal) -> Result<NonZeroU64, Failure> {
    let pair = &meta.spots[index];
    let places = digits(&meta.tokens, pair);
    let units = scale(&value, 2, places).map_err(|_| Failure::Invalid)?;
    if units == 0 {
        return Err(Failure::Invalid);
    }
    NonZeroU64::new(units).ok_or(Failure::Invalid)
}

fn main() {
    std::hint::black_box(units::succeeded as fn(Result<(), Failure>) -> bool);
    std::hint::black_box(convert as fn(&Meta, usize, f64) -> Result<NonZeroU64, Failure>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};
    fn market(size: u8, wei: u8) -> Meta {
        let token = |size, wei| Token {
            prefix: [0; 9],
            size,
            wei,
            tail: [0; 270],
        };
        Meta {
            spots: vec![Spot {
                base: 0,
                quote: 1,
                tail: [0; 2],
            }],
            tokens: vec![token(size, 1), token(10, wei)],
        }
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Spot>(), 32);
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, size), 72);
        assert_eq!(offset_of!(Token, wei), 73);
        assert_eq!(offset_of!(Meta, tokens), 24);
        assert_eq!((size_of::<Failure>(), align_of::<Failure>()), (112, 16));
        assert_eq!(size_of::<Result<NonZeroU64, Failure>>(), 112);
    }
    #[test]
    fn float_before_lookup() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX] {
            assert!(matches!(convert(&market(2, 5), 1, x), Err(Failure::Float)));
        }
    }
    #[test]
    fn scaling_and_midpoints() {
        assert_eq!(convert(&market(2, 5), 0, 1.25).unwrap().get(), 1250);
        for (price, n) in [(1.5, 2), (2.5, 2), (3.5, 4)] {
            assert_eq!(convert(&market(7, 7), 0, price).unwrap().get(), n);
        }
        assert_eq!(
            convert(&market(0, 19), 0, 0.5).unwrap().get(),
            5_000_000_000_000_000_000
        );
    }
    #[test]
    fn refused_units() {
        for price in [0., -0., 0.5, -1., -3.] {
            assert!(matches!(
                convert(&market(0, 0), 0, price),
                Err(Failure::Invalid)
            ));
        }
        for places in [19, 20, 255] {
            assert!(matches!(
                convert(&market(0, places), 0, 1.),
                Err(Failure::Invalid)
            ));
        }
        assert!(matches!(
            finish(&market(0, 0), 0, Decimal::from(i64::MAX)),
            Err(Failure::Invalid)
        ));
        assert_eq!(
            finish(&market(0, 0), 0, Decimal::from(i64::MAX - 1))
                .unwrap()
                .get(),
            i64::MAX as u64 - 1
        );
        assert!(matches!(
            finish(&market(0, 1), 0, Decimal::MAX),
            Err(Failure::Invalid)
        ));
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn bad_spot() {
        let _ = convert(&market(0, 1), 1, 1.);
    }
    #[test]
    fn bad_token() {
        for quote in [true, false] {
            let mut meta = market(0, 1);
            if quote {
                meta.spots[0].quote = 2
            } else {
                meta.spots[0].base = 2
            };
            assert!(std::panic::catch_unwind(|| convert(&meta, 0, 1.)).is_err());
        }
    }
    #[test]
    #[should_panic(expected = "subtract with overflow")]
    fn negative_precision() {
        let _ = convert(&market(3, 2), 0, 1.);
    }
}
