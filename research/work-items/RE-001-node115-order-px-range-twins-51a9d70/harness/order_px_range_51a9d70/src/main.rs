#![forbid(unsafe_code)]
//! Clean-room rustc 1.95.0 reconstruction of node #115 first-party `l1`
//! generic order price-range wire validator monomorphized for:
//! - `SpotMeta`: `0x51a9d70..0x51aa23b` (`1,227 B`, FDE `#101358`, `NO-LSDA`)
//! - `PerpMeta`: `0x51aa240..0x51aa70b` (`1,227 B`, FDE `#101359`, `NO-LSDA`)

use dec::{parse_decimal, Decimal, Error, Px};
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

impl Side {
    #[inline(always)]
    fn px_cmp_fail(self, a: Px, b: Px) -> bool {
        (a == b) | ((a < b) ^ (self == Side::Ask))
    }
}

pub struct Unvalidated<T>(pub T);

impl Unvalidated<String> {
    #[inline(always)]
    fn validate_ref<'a>(&'a self) -> Result<&'a String, Error<'a>> {
        if self.0.len() < 101 {
            Ok(&self.0)
        } else {
            Err(Error::TooLong(&self.0))
        }
    }
}

pub struct FirstWire {
    pub px: Unvalidated<String>,
    pub flag: bool,
}

pub struct RangeWire {
    pub first: Option<FirstWire>,
    pub second: Option<Unvalidated<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedRange {
    pub second: Option<Px>,
    pub first: Option<(Px, bool)>,
}

pub trait Meta {
    fn decimal_to_px<'a>(&self, asset: usize, d: Decimal) -> Result<Px, Error<'a>>;
}

pub struct SpotMeta(pub [u64; 8]);
pub struct PerpMeta(pub [u64; 12]);

/// Stand-in for `SpotMeta` price scaler `0x5a00b00` (FDE `#116354`).
impl Meta for SpotMeta {
    #[inline(never)]
    fn decimal_to_px<'a>(&self, asset: usize, d: Decimal) -> Result<Px, Error<'a>> {
        let raw = (d.0[2] as u64) | ((d.0[3] as u64) << 32);
        if black_box((self.0[0], asset, d)).1 == usize::MAX {
            return Err(Error::Pad(black_box([1; 6])));
        }
        NonZeroU64::new(raw)
            .map(Px)
            .ok_or_else(|| Error::Pad(black_box([1; 6])))
    }
}

/// Stand-in for `PerpMeta` price scaler `0x5a00cc0` (FDE `#116355`).
impl Meta for PerpMeta {
    #[inline(never)]
    fn decimal_to_px<'a>(&self, asset: usize, d: Decimal) -> Result<Px, Error<'a>> {
        let raw = (d.0[2] as u64) | ((d.0[3] as u64) << 32);
        if black_box((self.0[0], asset, d)).1 == usize::MAX {
            return Err(Error::Pad(black_box([2; 6])));
        }
        NonZeroU64::new(raw)
            .map(Px)
            .ok_or_else(|| Error::Pad(black_box([2; 6])))
    }
}

fn parse_px<'a, M: Meta>(
    u: &'a Unvalidated<String>,
    asset: usize,
    meta: &M,
) -> Result<Px, Error<'a>> {
    meta.decimal_to_px(asset, parse_decimal(u.validate_ref()?)?)
}

#[inline(never)]
pub fn parse_range<'a, M: Meta>(
    wire: &'a RangeWire,
    asset: usize,
    side: Side,
    ref_px: Px,
    meta: &M,
) -> Result<ParsedRange, Error<'a>> {
    if wire.first.is_none() && wire.second.is_none() {
        return Err(Error::OrderErrDb);
    }
    let first = match &wire.first {
        Some(f) => Some((parse_px(&f.px, asset, meta)?, f.flag)),
        None => None,
    };
    let second = wire
        .second
        .as_ref()
        .map(|s| parse_px(s, asset, meta))
        .transpose()?;
    if let Some(px2) = second {
        if let Some((px1, _)) = first {
            if side.px_cmp_fail(px2, px1) {
                return Err(Error::OrderErrD9);
            }
        } else if side.px_cmp_fail(px2, ref_px) {
            return Err(Error::OrderErrDa);
        }
    }
    Ok(ParsedRange { second, first })
}

fn main() {
    black_box(
        parse_range::<SpotMeta>
            as for<'a, 'b> fn(&'a RangeWire, usize, Side, Px, &'b SpotMeta) -> Result<ParsedRange, Error<'a>>,
    );
    black_box(
        parse_range::<PerpMeta>
            as for<'a, 'b> fn(&'a RangeWire, usize, Side, Px, &'b PerpMeta) -> Result<ParsedRange, Error<'a>>,
    );
    black_box(<SpotMeta as Meta>::decimal_to_px as fn(&SpotMeta, usize, Decimal) -> Result<Px, Error<'_>>);
    black_box(<PerpMeta as Meta>::decimal_to_px as fn(&PerpMeta, usize, Decimal) -> Result<Px, Error<'_>>);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(v: u64) -> Px {
        Px(NonZeroU64::new(v).unwrap())
    }

    #[test]
    fn rejects_empty_wire_with_0xdb() {
        let w = RangeWire { first: None, second: None };
        let sm = SpotMeta([0; 8]);
        assert_eq!(parse_range(&w, 0, Side::Bid, px(100), &sm), Err(Error::OrderErrDb));
    }

    #[test]
    fn rejects_overlong_text_with_0x158_pointer() {
        let long = "1".repeat(101);
        let w1 = RangeWire {
            first: Some(FirstWire { px: Unvalidated(long.clone()), flag: true }),
            second: None,
        };
        let sm = SpotMeta([0; 8]);
        let err1 = parse_range(&w1, 0, Side::Bid, px(100), &sm).unwrap_err();
        assert_eq!(err1, Error::TooLong(&w1.first.as_ref().unwrap().px.0));

        let w2 = RangeWire { first: None, second: Some(Unvalidated(long)) };
        let pm = PerpMeta([0; 12]);
        let err2 = parse_range(&w2, 0, Side::Ask, px(100), &pm).unwrap_err();
        assert_eq!(err2, Error::TooLong(&w2.second.as_ref().unwrap().0));
    }

    #[test]
    fn enforces_side_directional_bounds_0xd9_and_0xda() {
        let sm = SpotMeta([0; 8]);
        let pm = PerpMeta([0; 12]);

        // second only vs ref_px: Bid requires px2 > ref_px, Ask requires px2 < ref_px
        let w_sec = RangeWire { first: None, second: Some(Unvalidated("100".into())) };
        assert_eq!(parse_range(&w_sec, 0, Side::Bid, px(100), &sm), Err(Error::OrderErrDa));
        assert_eq!(parse_range(&w_sec, 0, Side::Bid, px(99), &sm), Ok(ParsedRange { second: Some(px(100)), first: None }));
        assert_eq!(parse_range(&w_sec, 0, Side::Ask, px(100), &pm), Err(Error::OrderErrDa));
        assert_eq!(parse_range(&w_sec, 0, Side::Ask, px(101), &pm), Ok(ParsedRange { second: Some(px(100)), first: None }));

        // both present: Bid requires px2 > px1, Ask requires px2 < px1
        let w_both = RangeWire {
            first: Some(FirstWire { px: Unvalidated("50".into()), flag: true }),
            second: Some(Unvalidated("60".into())),
        };
        assert_eq!(
            parse_range(&w_both, 0, Side::Bid, px(10), &sm),
            Ok(ParsedRange { second: Some(px(60)), first: Some((px(50), true)) })
        );
        assert_eq!(parse_range(&w_both, 0, Side::Ask, px(10), &pm), Err(Error::OrderErrD9));
    }

    #[test]
    fn allows_first_only_for_both_spot_and_perp() {
        let w = RangeWire {
            first: Some(FirstWire { px: Unvalidated("42".into()), flag: false }),
            second: None,
        };
        assert_eq!(
            parse_range(&w, 0, Side::Bid, px(100), &SpotMeta([0; 8])),
            Ok(ParsedRange { second: None, first: Some((px(42), false)) })
        );
        assert_eq!(
            parse_range(&w, 0, Side::Ask, px(100), &PerpMeta([0; 12])),
            Ok(ParsedRange { second: None, first: Some((px(42), false)) })
        );
    }
}
