//! The split of the dust proceeds 0x3bfaec0 on node #115 (slot 0x64e78f0;
//! FDE 0x3bfaec0..0x3bfb644). begin_block 0x54a9c70 calls it after the spot
//! system order has sold the dust that [`crate::spot_dust_gather`] collected.
//! Evidence: research/work-items/RE-008-i3919-begin-block-dust-proceeds (44
//! runs of the #115 bytes with the split and its callees as target code).
use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::spot_clearinghouse::{
    SpotClearinghouse, SpotClearinghouseError, reconcile_pro_rata_distribution,
};
use node115_orderbook::SYSTEM_USER_EE;

type Address = [u8; 20];

/// The quote token of the proceeds.
const TOKEN: usize = 0;

/// What 0x3bfaec0 did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DustProceeds {
    /// The returned set: every user reached, also with a share of 0.
    pub paid: BTreeSet<Address>,
    /// Calls of the alert 0x4524e40 with 0x6487460: a user's total saturated.
    pub saturation_reports: usize,
    /// The system balance did not cover a share, so that user and those after
    /// it got nothing. The target reports no error.
    pub stopped: bool,
}

/// 0x3bfaec0 `(out, spot, &users, total)`: pays `total` of token 0 from the
/// system address to the users of a dust group.
///
/// 1. 0x3bfd3c0 splits `total` in proportion to `amounts` (no smallest share,
///    claw-back fraction 1.0). Its error is returned before any change.
/// 2. In the order of the split (largest amount first, ties by address),
///    0x3bf4b00 puts each share on hold at the system address. If it refuses,
///    the loop ends.
/// 3. The share leaves total and hold of the system address, `(user, 0)` is
///    recorded at spot +0x590 (0x3c003c0, `records` here) and the user's total
///    gains the share, saturating. Holds and `entry_ntl` stay.
pub fn pay_dust_proceeds(
    spot: &mut SpotClearinghouse,
    records: &mut BTreeMap<Address, BTreeSet<usize>>,
    amounts: &BTreeMap<Address, u64>,
    total: u64,
) -> Result<DustProceeds, SpotClearinghouseError> {
    let rows = amounts
        .iter()
        .map(|(user, amount)| (*user, *amount))
        .collect();
    let shares = reconcile_pro_rata_distribution(rows, total, 0, 1.0)?;
    let mut out = DustProceeds::default();
    for (user, share) in shares {
        if !reserve(spot, share) {
            out.stopped = true;
            break;
        }
        let system = spot.user_states.entry(SYSTEM_USER_EE).or_default();
        let system = system.entry(TOKEN).or_default();
        system.total -= share;
        system.hold -= share;
        let row = spot.user_states.entry(user).or_default();
        let balance = row.entry(TOKEN).or_default();
        records.entry(user).or_default().insert(TOKEN);
        balance.total = balance.total.checked_add(share).unwrap_or_else(|| {
            out.saturation_reports += 1;
            u64::MAX
        });
        out.paid.insert(user);
    }
    Ok(out)
}

/// 0x3bf4b00 for the system address: a share of 0 needs only the token. A
/// missing token entry is created even if the hold is refused.
fn reserve(spot: &mut SpotClearinghouse, share: u64) -> bool {
    if spot.tokens.is_empty() {
        return false;
    }
    if share == 0 {
        return true;
    }
    let Some(row) = spot.user_states.get_mut(&SYSTEM_USER_EE) else {
        return false;
    };
    let balance = row.entry(TOKEN).or_default();
    match balance.hold.checked_add(share) {
        Some(hold) if hold <= balance.total => {
            balance.hold = hold;
            true
        }
        _ => false,
    }
}
