//! Quantities whose arithmetic reports instead of wrapping.
use std::hint::black_box;
use std::panic::Location;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wei(pub u64);

macro_rules! checked_sub {
    ($t:ident) => {
        impl Sub for $t {
            type Output = $t;
            #[inline]
            fn sub(self, rhs: Self) -> $t {
                match self.0.checked_sub(rhs.0) {
                    Some(v) => $t(v),
                    None => {
                        quantity_alert(0, Location::caller());
                        $t(0)
                    }
                }
            }
        }
    };
}

mod impl_wei;

/// Stand-in for 0x4524e40, called through the GOT.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}
