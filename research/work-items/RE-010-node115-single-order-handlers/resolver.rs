#![forbid(unsafe_code)]
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    Other([u128; 6]) = 417,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}
#[inline(never)]
pub fn market(asset: u32, dexes: &[u8; 16], spot: &[u8; 16]) -> Result<Market, ActionError> {
    std::hint::black_box((asset, dexes, spot));
    std::hint::black_box(Ok(Market::Perp(0)))
}
