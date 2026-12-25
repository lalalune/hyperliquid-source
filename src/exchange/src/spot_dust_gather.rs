//! The dust collection 0x3bfc7e0 on node #115 (slot 0x64e78d8; FDE
//! 0x3bfc7e0..0x3bfcf57). begin_block 0x54a9c70 calls it at 0x54ad620 for a
//! dust group before the sweep 0x3bfc100 ([`crate::spot_system_sweep`]).
//! Evidence: research/work-items/RE-008-node115-begin-block-spot-dust-gather
//! (32 runs of the #115 bytes with every callee as target code).
use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use node115_orderbook::SYSTEM_USER_EE;

use crate::spot_system_sweep::SweepScalePanic;

type Address = [u8; 20];

/// What 0x3bfc7e0 did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DustGather {
    /// The saturating sum of the group's totals, credited to the system
    /// address.
    pub amount: u64,
    /// Calls of the alert 0x4524e40 with 0x6487460: the sum, a user's
    /// `hold + total`, and the system total each report a carry once.
    pub saturation_reports: usize,
    /// The credit valued the system balance through 0x434f660 (px nonzero
    /// and a token other than 0).
    pub priced: bool,
}

/// 0x3bfc7e0 `(spot, token, &users, px)`.
///
/// For each user of the group, in the argument's order (the amounts stored
/// with them are not read): the user row and the token entry are created
/// with `or_default` if missing, the total is added to the sum (saturating),
/// `hold + total` is checked for a carry, and the token entry is removed
/// from the row. Then 0x3bfa910 credits the sum to the system address with
/// `px` as the entry-notional price; the credit first records `(system,
/// token)` in the spot clearinghouse map at +0x590 (0x3c003c0, `records`
/// here). A held balance is moved with the rest; its hold is dropped with the
/// entry. The system address's own balance, if it is in the group, is
/// removed and credited back.
pub fn gather_dust_to_system(
    spot: &mut SpotClearinghouse,
    records: &mut BTreeMap<Address, BTreeSet<usize>>,
    token: usize,
    users: &[Address],
    px: u64,
) -> Result<DustGather, SweepScalePanic> {
    let mut amount = 0u64;
    let mut saturation_reports = 0;
    for user in users {
        let row = spot.user_states.entry(*user).or_default();
        let balance = row.entry(token).or_default();
        let total = balance.total;
        amount = amount.checked_add(total).unwrap_or_else(|| {
            saturation_reports += 1;
            u64::MAX
        });
        if balance.hold.checked_add(total).is_none() {
            saturation_reports += 1;
        }
        row.remove(&token);
    }
    records.entry(SYSTEM_USER_EE).or_default().insert(token);
    let tokens = &spot.tokens;
    let balance = spot
        .user_states
        .entry(SYSTEM_USER_EE)
        .or_default()
        .entry(token)
        .or_default();
    let mut priced = false;
    let mut scale_failed = false;
    let outcome = balance
        .apply_delta(token, false, amount, px != 0, |wei| {
            priced = true;
            match tokens.get(token).map(|spec| spec.wei_per_lot()) {
                Some(Ok(divisor)) => match wei.checked_mul(px) {
                    Some(product) => Some(product / divisor),
                    None => (wei / divisor).checked_mul(px),
                },
                _ => {
                    scale_failed = true;
                    None
                }
            }
        })
        .expect("a credit does not fail");
    if outcome.total_overflow_saturated {
        saturation_reports += 1;
    }
    if scale_failed {
        return Err(SweepScalePanic);
    }
    Ok(DustGather {
        amount,
        saturation_reports,
        priced,
    })
}
