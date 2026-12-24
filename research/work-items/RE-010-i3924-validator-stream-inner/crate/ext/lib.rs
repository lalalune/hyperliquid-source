//! MIT, RE-010 #3924. Stand-ins for the callees outside the comparison (the node's decimal parser,
//! the f64 conversion and the vote tracker live in other crates and are called through the GOT).
//! They exist so the image links; they are never compared. The types repeat the caller's layouts.
#![allow(dead_code)]
use std::hint::black_box as b;
pub type User = [u8; 20];
#[repr(C)]
pub struct Decimal { flags: u32, hi: u32, lo: u32, mid: u32 }
pub struct Date(i32);
pub struct TimeOfDay { secs: u32, frac: u32 }
/// The block time, 12 bytes, align 4 (the shape of a date plus a time of day).
pub struct Time { date: Date, time: TimeOfDay }
pub struct Tracker([u64; 8]);
/// Only the `Ok` tag (0x1a2) of the caller's 112-byte `Result` is produced.
#[repr(C, u16)]
pub enum Reply<T> { Ok(T) = 0x1a2, Other([u64; 13]) = 0 }

/// Stand-ins for the external callees, defined so the image links; never compared.
macro_rules! ext {
    ($vote:ident, $parse:ident, $float:ident) => {
        #[no_mangle]
        #[inline(never)]
        pub fn $parse(s: &str) -> Reply<Decimal> {
            b(s);
            b(Reply::Ok(Decimal { flags: 0, hi: 0, lo: 1, mid: 0 }))
        }
        #[no_mangle]
        #[inline(never)]
        pub fn $float(d: &Decimal) -> Option<f64> {
            b(d);
            b(Some(1.0))
        }
        #[no_mangle]
        #[inline(never)]
        pub fn $vote(t: &mut Tracker, time: &Time, user: &User, rate: f64) -> Reply<()> {
            b((t, time, user, rate));
            b(Reply::Ok(()))
        }
    };
}
// One set for all three copies: the node's copies call the same GOT slots 0x64e4e60 (0x43099f0),
// 0x64e4e68 (0x5c44b40) and 0x64e79a8 (0x3c122f0).
ext!(vote_rate, parse_decimal, decimal_to_f64);
