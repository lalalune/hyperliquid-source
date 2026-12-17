#![forbid(unsafe_code)]
//! Parse a decimal token amount.

use std::hint::black_box;

use crate::err::L1Err;

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 9],           // +0x00
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct Meta {
    pub pad00: [u64; 3],
    pub token_infos: Vec<TokenInfo>, // +0x18
}

/// Four-word decimal value.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Decimal(pub [u32; 4]);

static ZERO: Decimal = Decimal([0; 4]);

/// Boundary for `0x5c456c0` (body not modelled).
#[inline(never)]
pub(crate) fn exceeds(value: &Decimal, other: &Decimal) -> bool {
    black_box((value, other));
    black_box(true)
}

/// Boundary for the GOT slot `0x64e4e60` (body not modelled).
#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, L1Err> {
    black_box(text);
    black_box(Ok(Decimal([1; 4])))
}

/// Boundary for the GOT slot `0x64e6468` (body not modelled).
#[inline(never)]
pub fn to_units(value: Decimal, flag: bool, decimals: u8) -> Result<u64, L1Err> {
    black_box((&value, flag, decimals));
    black_box(Ok(1))
}

/// Target `0x3c4a730` (398 B).
#[inline(never)]
pub fn parse_amount_3c4a730(meta: &Meta, token: usize, text: &String) -> Result<u64, L1Err> {
    let value = parse_decimal(text)?;
    if !exceeds(&value, &ZERO) {
        return Err(L1Err::ZeroAmount);
    }
    let decimals = meta.token_infos.get(token).unwrap().wei_decimals;
    Ok(to_units(value, false, decimals)?)
}

/// Second caller, so the comparison keeps its reference arguments.
#[inline(never)]
pub(crate) fn exceeds_aux(values: &[Decimal; 2]) -> bool {
    exceeds(&values[0], &values[1])
}

#[inline(never)]
pub fn anchor() {
    black_box(exceeds_aux as fn(&[Decimal; 2]) -> bool);
    black_box(parse_decimal as fn(&str) -> Result<Decimal, L1Err>);
    black_box(to_units as fn(Decimal, bool, u8) -> Result<u64, L1Err>);
    black_box(parse_amount_3c4a730 as fn(&Meta, usize, &String) -> Result<u64, L1Err>);
}
