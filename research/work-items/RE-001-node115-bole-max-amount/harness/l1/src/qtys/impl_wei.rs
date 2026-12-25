use base::overflow_event;
use std::panic::Location;
#[rustfmt::skip]
macro_rules! wei { () => { impl std::ops::Add for Wei { type Output = Self; fn add(self, r: Self) -> Self { match self.0.checked_add(r.0) { Some(v) => Self(v), None => { overflow_event(0, Location::caller()); Self(self.0.saturating_add(r.0)) } } } } } }

wei!();
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Wei(pub u64);
