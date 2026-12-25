/// Sum, or the saturated sum if it overflows. A trait method stays a call until ThinLTO.
pub trait SatAdd: Copy {
    fn sat_add(self, other: Self) -> Self;
}

impl SatAdd for u64 {
    fn sat_add(self, other: u64) -> u64 {
        let (sum, over) = self.overflowing_add(other);
        Some(sum)
            .filter(|_| !over)
            .unwrap_or_else(|| self.saturating_add(other))
    }
}
