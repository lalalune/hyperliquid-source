#![allow(dead_code)]
pub mod err;
use err::L1Err;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Decimal { flags: u32, hi: u32, lo: u32, mid: u32 }

/// Boundaries of other crates in the node (GOT slots); bodies not modelled. All three can unwind, as in #115: a stub that
/// cannot unwind makes the compiler drop its call from the exception table of the caller.
#[inline(never)]
pub fn parse_address(s: &str) -> anyhow::Result<Address> {
    if black_box(s).len() == 3 { anyhow::bail!("bad") }
    Ok(black_box(Address([0; 20])))
}
#[inline(never)]
pub fn text_to_decimal(s: &str) -> Result<Decimal, L1Err> {
    assert!(black_box(s).len() != 3);
    black_box(Ok(Decimal { flags: 0, hi: 0, lo: 0, mid: 0 }))
}
#[inline(never)]
pub fn scale_decimal_to_u64(d: &Decimal, mode: u8, digits: u8) -> Result<u64, L1Err> {
    assert!(black_box((d as *const _ as usize, mode, digits)).0 != 3);
    black_box(Ok(0))
}

/// Target 0x44c83f0 (707 B): "<amount>" or "<amount> subaccount:<address>".
#[inline(never)]
pub fn usd_and_subaccount(s: &str) -> Result<(u64, Option<Address>), L1Err> {
    if s.is_empty() {
        return Err(L1Err::BadUsdAmount);
    }
    let parts: Vec<&str> = s.splitn(2, "subaccount:").collect();
    let (amount, sub) = match parts.as_slice() {
        [amount] => (*amount, None),
        [amount, sub] => (amount.trim_end(), Some(parse_address(sub).map_err(|_| L1Err::BadSubaccount)?)),
        _ => return Err(L1Err::BadUsdAmount),
    };
    let d = text_to_decimal(amount)?;
    let v = scale_decimal_to_u64(&d, 2, 6)?;
    Ok((v, sub))
}

/// Keeps the functions. It has an exception table of its own and follows in the unit, so the record above is not the last of .eh_frame,
/// which would end in extra padding.
#[inline(never)]
pub fn anchor() {
    let text = black_box(String::from("1"));
    let _ = black_box(text_to_decimal(&text));
    black_box(usd_and_subaccount as fn(&str) -> Result<(u64, Option<Address>), L1Err>);
    black_box(parse_address as fn(&str) -> anyhow::Result<Address>);
    black_box(text_to_decimal as fn(&str) -> Result<Decimal, L1Err>);
    black_box(scale_decimal_to_u64 as fn(&Decimal, u8, u8) -> Result<u64, L1Err>);
}
