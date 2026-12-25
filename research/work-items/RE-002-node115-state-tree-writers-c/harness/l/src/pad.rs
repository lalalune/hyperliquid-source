//! Filler, not part of the state: functions whose only purpose is their size. rustc joins the smallest codegen units
//! first, so bodies of a chosen size decide which unit the last small library modules (among them core::slice) join.
#[allow(unused_macros)]
macro_rules! x2 { ($($t:tt)*) => { $($t)* $($t)* } }
#[cfg(pads)] pub mod p0 { #[inline(never)] pub fn pad(s: &mut [u64; 4], k: u64) { x2!{x2!{x2!{x2!{s[1] ^= s[0] & 5; s[0] ^= s[1] | k;}}}} } }
#[cfg(pads)] pub mod p1 { #[inline(never)] pub fn pad(s: &mut [u64; 4], k: u64) { x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{s[1] ^= s[0] & 7; s[0] ^= s[1] | k;}}}}}}}}}}} } }
#[cfg(pads)] pub mod p2 { #[inline(never)] pub fn pad(s: &mut [u64; 4], k: u64) { x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{s[1] ^= s[0] & 9; s[0] ^= s[1] | k;}}}}}}}}}}} } }
#[cfg(pads)] pub mod p3 { #[inline(never)] pub fn pad(s: &mut [u64; 4], k: u64) { x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{s[1] ^= s[0] & 11; s[0] ^= s[1] | k;}}}}}}}}}}} } }
#[cfg(pads)] pub mod p4 { #[inline(never)] pub fn pad(s: &mut [u64; 4], k: u64) { x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{x2!{s[1] ^= s[0] & 13; s[0] ^= s[1] | k;}}}}}}}}}}} } }
#[cfg(pads)] pub fn all() { std::hint::black_box(p0::pad as fn(&mut _, _)); std::hint::black_box(p1::pad as fn(&mut _, _)); std::hint::black_box(p2::pad as fn(&mut _, _)); std::hint::black_box(p3::pad as fn(&mut _, _)); std::hint::black_box(p4::pad as fn(&mut _, _)); }
#[cfg(not(pads))] pub fn all() {}
