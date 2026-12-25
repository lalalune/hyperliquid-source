//! Plain types shared by the harness crates.
pub type User = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct PeriodCounter { pub count: u64, pub last: Time }

use std::panic::Location;
/// 0x4524e40, reports an overflow.
#[inline(never)]
pub fn overflow_event(kind: u32, at: &'static Location<'static>) {
    if std::hint::black_box(false) { panic!() }
    std::hint::black_box((kind, at));
}
/// An unsigned amount with checked steps.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
impl Wei {
    #[inline]
    #[track_caller]
    pub fn minus(self, other: Wei) -> Wei {
        Wei(self.0.checked_sub(other.0).unwrap_or_else(|| { overflow_event(0, Location::caller()); 0 }))
    }
}
/// A signed value.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signed(pub i64);
impl Signed {
    #[inline]
    pub fn of(x: u64) -> Signed { Signed(i64::try_from(x).unwrap()) }
    /// Not `#[inline]`: the node's registers show that this step was compiled as a function of its own and inlined later.
    #[track_caller]
    pub fn minus(self, other: Signed) -> Signed {
        Signed(self.0.checked_sub(other.0).unwrap_or_else(|| { overflow_event(0, Location::caller()); self.0.saturating_sub(other.0) }))
    }
    #[inline]
    pub fn positive(self) -> u64 { self.0.max(0) as u64 }
}
