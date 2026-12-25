//! Node #115 lending quote at 0x3694920, after collection resolution.
//! Sides are in storage order. The vault caller requests the second.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    FirstCeil,
    SecondFloor,
}

/// Payload of the error variant. The vault discards either failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum QuoteError {
    Overflow = 3,
    MissingReserve = 9,
}

/// Reserve indices and scaled position amounts in the same order as
/// the two sides of the 0x0811 lending read. A missing position is
/// worth zero only after the reserve has been found.
pub fn lending_quote(
    side: Side,
    indices: Option<[u64; 2]>,
    scaled: impl FnOnce() -> Option<[u64; 2]>,
) -> Result<u64, QuoteError> {
    let slot = usize::from(side == Side::SecondFloor);
    let index = indices.ok_or(QuoteError::MissingReserve)?[slot];
    let Some(amounts) = scaled() else {
        return Ok(0);
    };
    let product = u128::from(index) * u128::from(amounts[slot]);
    const SCALE: u128 = 100_000_000_000_000;
    let value = match side {
        Side::FirstCeil => product.div_ceil(SCALE),
        Side::SecondFloor => product / SCALE,
    };
    u64::try_from(value).map_err(|_| QuoteError::Overflow)
}
