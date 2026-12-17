#![forbid(unsafe_code)]
//! Clean-room stand-ins for the l1 quantity types reached from the two-leg settle routine.
use std::hint::black_box;
use std::panic::Location;

/// Out-of-line quantity alert (called by Wei SubAssign on underflow; target Location impl_wei.rs:6:1).
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
impl std::ops::SubAssign for Wei {
    fn sub_assign(&mut self, rhs: Self) {
        match self.0.checked_sub(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                quantity_alert(0, Location::caller());
                self.0 = self.0.saturating_sub(rhs.0);
            }
        }
    }
}

pub struct Px(pub u64);
pub struct Sz(pub u64);

/// 0xf8-byte value returned (as Option, None = tag 3 at offset 0) by the local 0x2c62820 / 0x55e16d0 callee.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QKind { A, B, C }
#[repr(C)]
pub struct Quote { pub kind: QKind, pub body: [u64; 30] }
impl Quote {
    /// Stand-in for the cross-crate GOT callee 0x64e7e60 (takes the quote by value plus two references).
    #[inline(never)]
    pub fn filled(self, b: &Px, c: &Sz) -> u64 { black_box((self.body[0], b, c)).0 }
}
