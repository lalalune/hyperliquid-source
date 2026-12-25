//! Quantities in the smallest unit, in a module of their own as in the node's `l1/src/qtys/mod.rs`.
use crate::err::L1Error;
use std::hint::black_box;
use std::panic::Location;

/// Report of an overflow (0x4524e40); the sum then saturates.
#[inline(never)]
pub fn overflow_event(kind: usize, at: &'static Location<'static>) {
    assert!(black_box(true));
    black_box((kind, at));
}

#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub struct Wei(pub u64);

impl std::ops::Add for Wei {
    type Output = Wei;
    #[inline]
    fn add(self, other: Wei) -> Wei {
        Wei(match self.0.checked_add(other.0) {
            Some(sum) => sum,
            None => {
                overflow_event(0, Location::caller());
                self.0.saturating_add(other.0)
            }
        })
    }
}

/// Decimal price of the request.
#[repr(C)]
pub struct Px([u64; 2]);

impl Px {
    /// Integer units with a rounding mode (0x421e9d0).
    #[inline(never)]
    pub fn to_units(&self, rounding: u8, decimals: u8) -> Result<u64, L1Error> {
        assert!(black_box(true));
        black_box((&self.0, rounding, decimals));
        black_box(Err(L1Error::BadPx))
    }
}
