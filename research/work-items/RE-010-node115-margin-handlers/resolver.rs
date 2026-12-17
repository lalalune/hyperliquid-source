#![forbid(unsafe_code)]
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    InvalidDecimal = 0xb0,
    NotRepresentable = 0xaf,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    TooLong(*const String) = 0x158,
    SpotNotSupported(usize) = 0x174,
    // Opaque owned variants preserve out-of-line drop glue. The native
    // contents and identifiers of these alternatives are not asserted.
    Detail(Vec<String>) = 410,
    Reasons(Vec<Vec<String>>) = 411,
    Other([u128; 6]) = 417,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

#[inline(never)]
pub fn market(asset: u32, dexes: &[u8; 16], spot: &[u8; 16]) -> Result<Market, ActionError> {
    black_box((asset, dexes, spot));
    black_box(Ok(Market::Perp(0)))
}
pub struct Decimal([u32; 4]);
#[inline(never)]
pub fn parse(text: &str) -> Result<Decimal, ActionError> {
    black_box(text);
    black_box(Ok(Decimal([0; 4])))
}
#[inline(never)]
pub fn convert(value: &Decimal) -> Option<f64> {
    black_box(value.0);
    black_box(Some(0.0))
}
