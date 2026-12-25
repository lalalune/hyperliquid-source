//! Inputs shared by the #115 margin read and vault valuation.

/// Resolved account balance (+0x48) and logical 72-byte position entries.
/// A tree snapshot must supply entries in ascending key order.
pub struct MarginAccount<'a> {
    pub balance: i64,
    pub positions: &'a [[u8; 72]],
}

impl MarginAccount<'_> {
    /// Both callers select all positions and initial requirements at 0x3beb980.
    /// The four words feed execute_margin_summary_precompile in this order.
    ///
    /// # Panics
    /// Requires valid snapshots with nonnegative prices, nonzero leverage,
    /// a price row for each asset and signed products that fit in i64.
    pub fn initial_summary(&self, prices: &[[u8; 96]]) -> (i64, u64, u64, i64) {
        let mut value = self.balance;
        let mut used = 0u64;
        let mut notional = 0u64;
        let mut other = self.balance;
        for row in self.positions {
            let asset = u64::from_le_bytes(row[..8].try_into().unwrap());
            let oracle = &prices[(asset % 10_000) as usize];
            let price = i64::from_le_bytes(oracle[32..40].try_into().unwrap());
            let size = i64::from_le_bytes(row[24..32].try_into().unwrap());
            assert!(price >= 0);
            let product = price.checked_mul(size).expect("invalid position notional");
            let magnitude = product.unsigned_abs();
            let leverage = u32::from_le_bytes(row[12..16].try_into().unwrap());
            let requirement = magnitude / u64::from(leverage);

            // 0x448b8b7 substitutes the positive part for isolated margin.
            let (amount, margin) = if row[8..12] == 1u32.to_le_bytes() {
                let offset = i64::from_le_bytes(row[16..24].try_into().unwrap());
                other = other.saturating_add(offset);
                let equity = product.saturating_add(offset);
                (equity, equity.max(0) as u64)
            } else {
                (product, requirement)
            };
            value = value.saturating_add(amount);
            used = used.saturating_add(margin);
            notional = notional.saturating_add(magnitude);
        }
        (value, used, notional, other)
    }
}
