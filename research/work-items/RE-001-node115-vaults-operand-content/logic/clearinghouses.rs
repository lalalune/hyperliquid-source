//! `l1/src/dex_registry/clearinghouses.rs`: the first house of the registry, line 11 column 29 in node #115.
use super::*;

/// The error has a destructor and is built before the check, as in the target.
#[inline(always)]
pub fn first_house(houses: &[Dex]) -> &Dex {
    let first = houses.first();
    let clearinghouse = first.ok_or(L1Err::NoDex);
//@11
    let ch0 = clearinghouse.unwrap();
    ch0
}
