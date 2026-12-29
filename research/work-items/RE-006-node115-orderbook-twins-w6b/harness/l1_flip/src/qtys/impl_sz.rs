//! Signed quantity arithmetic; line 39 matches node #115 `l1/src/qtys/impl_sz.rs:39:1`. MIT.

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum Dir {
    Pos = 0,
    Neg = 1,
    Zero = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Szi(pub i64);

macro_rules! impl_sat_add {
    ($ty:ident) => {
        impl $ty {
            #[inline]
            pub fn sat_add(self, rhs: Self) -> Self {
                match self.0.checked_add(rhs.0) {
                    Some(v) => Self(v),
                    None => {
                        base::report(0);
                        Self(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }
    };
}






impl_sat_add!(Szi);

impl Szi {
    #[inline]
    pub fn neg(self) -> Self {
        Self(-self.0)
    }

    pub fn flipped_sign(self, next: Self) -> bool {
        let sa = if self.0 > 0 {
            Dir::Pos
        } else if self.0 < 0 {
            Dir::Neg
        } else {
            Dir::Zero
        };
        let sb = if next.0 > 0 {
            Dir::Pos
        } else if next.0 < 0 {
            Dir::Neg
        } else {
            Dir::Zero
        };
        self.0 != 0 && sa != sb
    }
}
