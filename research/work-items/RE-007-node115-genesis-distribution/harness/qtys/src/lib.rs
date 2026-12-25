// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Wei amounts (model of the arithmetic that the node inlines from its quantity types).
use std::fmt;
use std::panic::Location;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

/// Stand-in for the node's report of a saturated subtraction.
#[inline(never)]
pub fn overflow_event(kind: u8, at: &'static Location<'static>) { std::hint::black_box((kind, at)); }

impl Wei {
    #[inline]
    pub fn checked_add(self, rhs: Self) -> Option<Self> { self.0.checked_add(rhs.0).map(Self) }
    #[inline]
    pub fn ratio(self, rhs: Self) -> f64 { self.0 as f64 / rhs.0 as f64 }
    /// Refuses factors outside 0..=1.01.
    #[inline]
    pub fn scaled(self, by: f64) -> Option<Self> {
        if !(0.0..=1.01).contains(&by) { return None }
        Some(Self(to_u64(self.0 as f64 * by)))
    }
}
const MAX: f64 = u64::MAX as f64;
#[inline]
fn to_u64(x: f64) -> u64 {
    let x = if !x.is_finite() { 0.0 } else if x < 0.0 || x > MAX { x.clamp(0.0, MAX) } else { x };
    x as u64
}
#[inline]
pub fn sum(rows: impl Iterator<Item = Wei>) -> Option<Wei> {
    let mut total = Wei(0);
    for wei in rows { total = total.checked_add(wei)?; }
    Some(total)
}
impl std::ops::Sub for Wei {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Self(v),
            None => { overflow_event(0, LOCATION); Self(0) }
        }
    }
}
impl std::ops::SubAssign for Wei { #[inline] fn sub_assign(&mut self, rhs: Self) { *self = *self - rhs; } }
const LOCATION: &Location<'static> = Location::caller();
impl fmt::Display for Wei { #[inline(never)] fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Wei({})", self.0) } }
impl fmt::Debug for Wei { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) } }
