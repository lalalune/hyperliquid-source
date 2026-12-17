//! Inputs to the fee discount scan in node #115 at 0x54c3534..0x54c3c5c.
//! The lookup callbacks supply logical results, independent of map storage.

use super::{UserAddress, sat_add, stake_level_bps};
use node115_assets::qtys::OverflowSink;

/// Projection of the link map at +0x40a0. A missing entry uses the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakeLink {
    Own,
    /// Tag 1, followed by the 20-byte address. Follow exactly one link.
    Linked(UserAddress),
    /// Tag 2 bypasses all stake queries.
    Excluded,
}

/// Return the level passed to the stake discount scan. Supply presence is tested
/// before the mode override. A present zero supply still allows collection.
/// The callbacks run in native order for the resolved address. A missing free
/// balance means zero. A failed collection discards all partial amounts.
pub fn level_for_user<'a, E>(
    user: UserAddress,
    link: StakeLink,
    mode: u8,
    supply: Option<u64>,
    delegated: impl FnOnce(UserAddress) -> u64,
    free: impl FnOnce(UserAddress) -> Option<u64>,
    requirements: impl FnOnce(UserAddress) -> Result<&'a [u64], E>,
    sink: &mut impl OverflowSink,
) -> f64 {
    let owner = match link {
        StakeLink::Own => user,
        StakeLink::Linked(address) => address,
        StakeLink::Excluded => return 0.0,
    };
    let Some(supply) = supply else {
        return 0.0;
    };
    let supply = if mode == 2 {
        100_000_000_000_000_000
    } else {
        supply
    };
    let total = delegated(owner);
    if total == 0 {
        return 0.0;
    }
    let available = free(owner).unwrap_or_default();
    let Ok(amounts) = requirements(owner) else {
        return 0.0;
    };
    // 0x54c3a30 reports each carry before either subtraction. Neither
    // subtraction reports a borrow. Free stake never increases the total.
    let required = amounts.iter().fold(0, |sum, &x| sat_add(x, sum, sink));
    let deduction = required.saturating_sub(available);
    stake_level_bps(total.saturating_sub(deduction), supply)
}
