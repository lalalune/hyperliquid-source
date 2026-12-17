//! Spot balance valuation for the tag-four volume gate.
use crate::vlm::SpotQuote;

impl SpotQuote {
    /// #115 0x3bf4e3b..0x3bf4e66. A zero price skips metadata entirely.
    /// The caller clears CL, so the division at 0x434f7f3 rounds down.
    /// Metadata is the token array at spot +0x30, length at +0x38.
    pub fn from_price(asset: u64, amount: u64, price: u64, metadata: &[[u8; 344]]) -> Self {
        if price == 0 {
            return Self::Missing;
        }
        let row = &metadata[asset as usize];
        let digits = row[73].checked_sub(row[72]).expect("negative spot scale");
        let scale = 10u64
            .checked_pow(digits.into())
            .expect("spot scale overflow");
        let value = u128::from(amount) * u128::from(price) / (100 * u128::from(scale));
        Self::Converted((value < u128::from(u64::MAX / 100)).then_some(value as u64))
    }
}
