//! MIT. Size of an order. A sum that overflows is reported and saturates.
use foundation::overflow_event;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sz(pub u64);
#[track_caller]
#[inline(always)]
fn here() -> &'static std::panic::Location<'static> {
    std::panic::Location::caller()
}
impl std::ops::Add for Sz {
    type Output = Self;
    #[inline]
    fn add(self, other: Self) -> Self {
        match self.0.checked_add(other.0) {
            Some(v) => Self(v),
            None => {
                overflow_event(0, here());
                Self(self.0.saturating_add(other.0))
            }
        }
    }
}
impl std::ops::AddAssign for Sz {
    #[inline]
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}
