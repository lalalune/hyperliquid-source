//! Quantities of a token.
macro_rules! impl_qty_sub {
    ($t:ident) => {
        impl std::ops::Sub for $t {
            type Output = $t;
            #[inline]
            fn sub(self, other: $t) -> $t {
                $t(self.0.checked_sub(other.0).unwrap_or_else(|| { ext::overflow_event(0, std::panic::Location::caller()); 0 }))
            }
        }
    };
}
mod impl_wei;
pub use impl_wei::Wei;
