#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::cmp::Ordering;
use std::hint::black_box;

/// 20-byte EVM/Hyperliquid user address with an opaque cross-crate `Ord`
/// boundary matching `#115`'s out-of-line `BTreeMap<User, ValSmall>::search_tree`
/// non-capturing ABI in `Exchange<A>::set_rate`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct User(pub [u8; 20]);

#[inline(never)]
pub fn cmp_user_opaque(a: &User, b: &User) -> Ordering {
    black_box(a as *const User as usize);
    black_box(b as *const User as usize);
    a.0.cmp(&b.0)
}

#[inline(never)]
pub fn cold_pad(a: &User, b: &User) {
    black_box((a, b));
}

impl PartialOrd for User {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for User {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        if black_box(false) {
            cold_pad(self, other);
            cold_pad(other, self);
            cold_pad(self, other);
            panic!("cmp");
        }
        cmp_user_opaque(self, other)
    }
}

/// 20-byte address with standard derived `Ord` (lowers to `memcmp@GOT` inside
/// inlined `BTreeSet::contains` / `BTreeMap::contains_key` loops).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Addr(pub [u8; 20]);

/// Fieldless role key enum (`u8` discriminant with derived `Ord`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum RoleKey {
    A,
    B,
    C,
    D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValSmall(pub [u64; 2]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Val184(pub [u64; 23]);

/// Minimal layout-equivalent `L1Error` model for `Exchange<A>::set_rate`
/// (`size = 112`, `align = 16`, `#[repr(u16)]`, max discriminant `0x1a1` so
/// `Result::Ok` uses niche `0x1a2`).
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    F64(f64) = 5,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    E95 = 0x95,
    EAf = 0xaf,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    NameTooLong(usize) = 0x158,
    Last = 0x1a1,
}

/// Minimal layout-equivalent `L1Error` model for `check_users`
/// (`size = 112`, `align = 16`, `#[repr(u16)]`, `E24 = 0x24`,
/// `E80(Addr, Addr) = 0x80`, `Last = 0x1a1`).
#[repr(u16)]
#[derive(Debug, PartialEq, Eq)]
pub enum ErrC {
    Pad([u128; 6]) = 0,
    E24 = 0x24,
    E80(Addr, Addr) = 0x80,
    Last = 0x1a1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Dec16(pub u32, pub u32, pub u32, pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time12(pub u32, pub u32, pub u32);

#[derive(Debug, Default)]
pub struct SubState(pub [u64; 4]);

#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<Dec16, L1Error> {
    if black_box(false) {
        return Err(L1Error::Last);
    }
    if s == "bad_dec" {
        return Err(L1Error::Small(7, 42));
    }
    if s == "bad_f64" {
        return Ok(Dec16(0xffff_ffff, 0, 0, 0));
    }
    Ok(Dec16(s.len() as u32, 1, 2, 3))
}

#[inline(never)]
pub fn decimal_to_f64(d: &Dec16) -> Option<f64> {
    if black_box(false) {
        return None;
    }
    if d.0 == 0xffff_ffff {
        None
    } else {
        Some(d.0 as f64 * 0.25)
    }
}

#[inline(never)]
pub fn apply_rate(
    sub: &mut SubState,
    time: &Time12,
    user: &User,
    rate: f64,
) -> Result<(), L1Error> {
    sub.0[0] = time.0 as u64;
    sub.0[1] = user.0[0] as u64;
    sub.0[2] = rate.to_bits();
    black_box(&sub.0);
    Ok(())
}
