// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Error type, in a crate of its own.
use std::collections::BTreeMap;

/// Error of the exchange, 0x70 bytes with a 16-bit tag; `Ok` of a result takes the tag 0x1a2.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>, String) = 4,
    Lists(BTreeMap<String, Vec<u64>>) = 5,
    Msg(String) = 6,
    NoToken = 0xfa,
    NoDex = 0x156,
    TooLong = 0x158,
    NoSpot = 0x195,
    Last(String) = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<usize, L1Err>>()];
