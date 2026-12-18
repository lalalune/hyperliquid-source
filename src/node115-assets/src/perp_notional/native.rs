/// Only the two returned errors are interpreted. The endpoints bound the
/// native error tag niche and opaque storage copied by the caller.
#[derive(Debug)]
#[repr(u16, align(16))]
pub enum NotionalFailure {
    #[doc(hidden)]
    OtherFirst = 0,
    TierLimit(f64) = 0x6c,
    Exposure = 0x6d,
    #[doc(hidden)]
    OtherLast([core::mem::MaybeUninit<u64>; 13]) = 0x1a1,
}

/// Price and size inputs passed by the two upper perp admission callers.
#[repr(C)]
pub struct NotionalRow {
    pub worst: u64,
    pub effective: u64,
    pub asset: u64,
    pub lots: u64,
    pub factor: u64,
    pub owner: [u8; 20],
}

impl NotionalRow {
    /// Exposure failure short-circuits the lookup. Overflow of the second
    /// product still needs the returned limit to construct the error.
    #[inline]
    pub fn check(
        self,
        cap: impl FnOnce(&Option<[u8; 20]>, u64, u64) -> u64,
    ) -> Result<(), NotionalFailure> {
        let row = self;
        let asset = row.asset;
        let worst = row.lots.checked_mul(row.worst);
        let factor = row.factor;
        if worst.is_none_or(|v| v > u64::MAX / 10) {
            return Err(NotionalFailure::Exposure);
        }
        let owner = Some(row.owner);
        let (value, overflow) = row.lots.overflowing_mul(row.effective);
        let limit = cap(&owner, asset, factor);
        if !(overflow || value >= i64::MAX as u64 || value > limit) {
            return Ok(());
        }
        Err(NotionalFailure::TierLimit(limit as f64 / 1_000_000.0))
    }
}
