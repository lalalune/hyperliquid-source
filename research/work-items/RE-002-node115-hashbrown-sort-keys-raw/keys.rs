//! Compile-only sort key shapes from the #115 sysroot residual census.
#![forbid(unsafe_code)]

use std::net::IpAddr;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Choice {
    First,
    Second,
    Third,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Flag(bool),
    Number(u64, Choice),
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Triple(i32, u32, u32);

macro_rules! sort_key {
    ($name:ident, $key:ty, $value:ty) => {
        pub fn $name(rows: &mut [($key, $value)]) {
            rows.sort_by(|left, right| left.0.cmp(&right.0));
        }
    };
}

sort_key!(key1, Key, u64);
sort_key!(key4, Key, [u64; 4]);
sort_key!(key5, Key, [u64; 5]);
sort_key!(key7, Key, [u64; 7]);
sort_key!(address, (IpAddr, u16), u64);
sort_key!(reference, &[u8; 16], &u64);
sort_key!(scalar, &u64, ());
sort_key!(signed, i32, [u32; 9]);
sort_key!(unsigned, u32, [u32; 9]);

pub fn triple(rows: &mut [(Triple, u64)]) {
    rows.sort();
}

pub fn bytes(rows: &mut [[u8; 4]]) {
    rows.sort();
}
