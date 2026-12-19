//! The system-address token sweep 0x3bfc100 on node #115 (slot 0x64e78e0;
//! FDE 0x3bfc100..0x3bfc378). Evidence:
//! research/work-items/RE-008-node115-begin-block-spot-dust-sweep (49 runs of
//! the #115 bytes with every callee as target code).
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use node115_orderbook::SYSTEM_USER_EE;

/// What the system-address sweep 0x3bfc100 (slot 0x64e78e0) did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSweep {
    /// No balance of the token, or a zero total: no further call.
    Nothing,
    /// The hold reservation 0x3bf4b00 refused (a nonzero hold, or a token
    /// past the token list): nothing changes.
    Refused,
    /// The whole total moved to `token_fees_collected`. `priced` is set when
    /// 0x3bfa910 valued the remaining zero balance through 0x434f660 (px
    /// given, token not 0, `entry_ntl` 0); `fees_saturated` when the fee add
    /// saturated and called the alert 0x4524e40 with 0x6487460.
    Swept {
        amount: u64,
        priced: bool,
        fees_saturated: bool,
    },
}

/// 0x434f660 panics (`Option::unwrap`, Location 0x6476a48,
/// l1/spot_meta.rs:1206:57) when the token row has `wei < sz` or
/// `10^(wei - sz)` overflows. The balance is already zero then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SweepScalePanic;

/// 0x3bfc100 `(spot, token, px)`: moves the whole balance of `token` held by
/// the system address into `token_fees_collected`. The spot system order
/// 0x54c9200 calls it with token 0 and px 0 (0x54c938a), begin_block
/// 0x54a9c70 likewise at 0x54addc9, and with a token and a price at
/// 0x54ad633, 0x54ad81a and 0x54ada76.
///
/// 1. The system row is looked up with `or_default` (0x4717fb0): a missing
///    row is created, empty, even when nothing is swept.
/// 2. A missing token entry or a zero total returns.
/// 3. 0x3bf4b00 puts the total on hold; it refuses a token past the token
///    list and any `hold + total > total`, i.e. a nonzero hold.
/// 4. 0x3bfa910 debits the total (total and hold become 0) with `px` as its
///    entry-notional price: with px nonzero and a token other than 0, a
///    nonzero `entry_ntl` below `u64::MAX / 100` becomes 0 and a zero one is
///    priced through 0x434f660 at the new zero total.
/// 5. `token_fees_collected[token]` gains the total, saturating.
pub fn sweep_system_token(
    spot: &mut SpotClearinghouse,
    token: usize,
    px: u64,
) -> Result<SystemSweep, SweepScalePanic> {
    let tokens = &spot.tokens;
    let row = spot.user_states.entry(SYSTEM_USER_EE).or_default();
    let Some(balance) = row.get_mut(&token) else {
        return Ok(SystemSweep::Nothing);
    };
    let total = balance.total;
    if total == 0 {
        return Ok(SystemSweep::Nothing);
    }
    let Some(spec) = tokens.get(token) else {
        return Ok(SystemSweep::Refused);
    };
    match balance
        .hold
        .checked_add(total)
        .filter(|&hold| hold <= total)
    {
        Some(hold) => balance.hold = hold,
        None => return Ok(SystemSweep::Refused),
    }
    let mut priced = false;
    let mut scale_failed = false;
    balance
        .apply_delta(token, true, total, px != 0, |left| {
            priced = true;
            match spec.wei_per_lot() {
                Ok(divisor) => match left.checked_mul(px) {
                    Some(product) => Some(product / divisor),
                    None => (left / divisor).checked_mul(px),
                },
                Err(_) => {
                    scale_failed = true;
                    None
                }
            }
        })
        .expect("the hold covers the debit");
    if scale_failed {
        return Err(SweepScalePanic);
    }
    let fees = spot.token_fees_collected.entry(token).or_default();
    let fees_saturated = fees.checked_add(total).is_none();
    *fees = fees.saturating_add(total);
    Ok(SystemSweep::Swept {
        amount: total,
        priced,
        fees_saturated,
    })
}
