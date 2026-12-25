pub mod l1_map;
pub use l1_map::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { pub day: std::num::NonZeroI32, pub seconds: u32, pub nanos: u32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
impl std::ops::Add for Wei {
    type Output = Wei;
    #[inline]
    fn add(self, rhs: Wei) -> Wei {
        let (x, over) = self.0.overflowing_add(rhs.0);
        if over { Wei(self.0.saturating_add(rhs.0)) } else { Wei(x) }
    }
}
impl std::ops::Mul<u64> for Wei {
    type Output = Wei;
    #[inline]
    fn mul(self, rhs: u64) -> Wei {
        let (x, over) = self.0.overflowing_mul(rhs);
        if over { Wei(self.0.saturating_mul(rhs)) } else { Wei(x) }
    }
}

/// Upstream user of the same stable sort.
pub fn sort_rows(v: &mut Vec<(Time, Wei)>) { v.sort() }
