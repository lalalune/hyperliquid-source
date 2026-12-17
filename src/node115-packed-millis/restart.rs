//! Normal-return state projection of the #115 gas_auction_restart caller
//! at 0x42306f0. Field names are descriptive. No Rust layout is assumed.
use crate::convert;
use core::num::NonZeroU64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartState {
    pub amount: Option<u64>,
    pub period: NonZeroU64,
    pub last_bucket: u64,
    pub multiplier: u64,
    pub value: u64,
    pub asset_index: usize,
    pub fallback: u64,
    pub pending: [u8; 5],
    pub previous: [u8; 5],
}

impl RestartState {
    /// Project the writes to the caller's 32-byte result. Bytes outside the
    /// active variant are unspecified. The precision slice represents byte
    /// 0x49 of each 0x158-byte record. Timing and observation are excluded.
    ///
    /// # Panics
    /// A present amount requires an in-range asset even on a skipped bucket.
    pub fn restart(
        &mut self,
        timestamp: [u32; 3],
        token: u64,
        precisions: &[u8],
        output: &mut [u8; 32],
    ) {
        let scaled = self.amount.map(|amount| {
            // Repeated rounding matters (e.g. table entry 25).
            let scale = (0..precisions[self.asset_index]).fold(1.0_f64, |v, _| v * 10.0);
            amount as f64 / scale
        });
        let [date, seconds, nanos] = timestamp;
        let bucket = convert(date, seconds, nanos).clamped / self.period;
        if bucket <= self.last_bucket {
            output[16..24].copy_from_slice(&2_u64.to_le_bytes());
            return;
        }
        self.last_bucket = bucket;
        self.value = match self.amount.take() {
            Some(amount) => amount.checked_mul(self.multiplier).unwrap_or(self.value),
            None => self.fallback,
        };
        self.previous = self.pending;
        self.pending[0] = 0;
        output[..8].copy_from_slice(&token.to_le_bytes());
        output[8..13].copy_from_slice(&self.previous);
        output[16..24].copy_from_slice(&u64::from(scaled.is_some()).to_le_bytes());
        if let Some(value) = scaled {
            output[24..].copy_from_slice(&value.to_le_bytes());
        }
    }
}
