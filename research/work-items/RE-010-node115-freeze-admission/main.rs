#![forbid(unsafe_code)]
//! Native layout probe for #115's first admission check at 0x2c202b0.
use boundary::Spot;
use std::collections::BTreeSet;
use std::mem::discriminant;
type Address = [u8; 20];

#[repr(C)]
pub struct Exchange {
    prefix: [u8; 0x90],
    spot: Spot,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

// Bound the success niche and the error envelope. No other error is emitted here.
#[repr(u16)]
pub enum Error {
    First = 0,
    Frozen = 0x16e,
    Other([u128; 6]) = 417,
}

#[inline(never)]
pub fn check_frozen(
    exchange: &Exchange,
    user: &Address,
    keys: &BTreeSet<AdmissionKey>,
) -> Result<(), Error> {
    for &key in keys {
        let frozen = match key {
            AdmissionKey::Dex(_) => false,
            AdmissionKey::Market(market) => {
                discriminant(&market) == discriminant(&Market::Spot(0)) && {
                    let (Market::Spot(index) | Market::Perp(index)) = market;
                    exchange.spot.pair(*user, index)
                }
            }
            AdmissionKey::Token(index) => exchange.spot.frozen(user, index),
            AdmissionKey::Outcome => false,
            AdmissionKey::Explicit(_) => false,
        };
        if frozen {
            return Err(Error::Frozen);
        }
    }
    Ok(())
}

fn main() {
    if let Some((exchange, user, keys)) = std::hint::black_box(None) {
        let _ = std::hint::black_box(check_frozen(exchange, user, keys));
    }
}
