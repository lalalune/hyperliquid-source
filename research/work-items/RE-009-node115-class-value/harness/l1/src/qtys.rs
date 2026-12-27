//! Amounts that saturate and report it.
use std::{ops::Add, panic::Location};
use val_base::{finite_clamp, overflow_event};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ntl(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Signed(pub i64);

macro_rules! quantity {
    ($t:ident) => {
        impl Add for $t {
            type Output = Self;
            #[inline]
            fn add(self, rhs: Self) -> Self {
                match self.0.checked_add(rhs.0) {
                    Some(v) => $t(v),
                    None => {
                        overflow_event(0, Location::caller());
                        $t(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }

        impl std::iter::Sum for $t {
            #[inline]
            fn sum<I: Iterator<Item = Self>>(rows: I) -> Self {
                rows.fold(Self::default(), Add::add)
            }
        }
    };
}
quantity!(Ntl);
quantity!(Signed);

impl Signed {
    const LIMIT: i64 = i64::MAX / 100;

    /// The amount in another quote, at most a hundredth of the range.
    #[inline]
    pub fn scale(self, ratio: f64) -> Signed {
        let v = finite_clamp(self.0 as f64 * ratio, i64::MIN as f64, i64::MAX as f64) as i64;
        if v.abs() > Self::LIMIT { Signed(v.clamp(-Self::LIMIT, Self::LIMIT)) } else { Signed(v) }
    }

    #[inline]
    pub fn positive(self) -> Ntl {
        Ntl(self.0.max(0) as u64)
    }
}

impl From<Ntl> for Signed {
    #[inline]
    fn from(value: Ntl) -> Signed {
        Signed(i64::try_from(value.0).unwrap())
    }
}

impl Ntl {
    pub fn signed(self) -> Signed {
        Signed(i64::try_from(self.0).unwrap())
    }
}
