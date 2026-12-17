//! Stand-in for the validator at 0x36a1c20, which is not reconstructed here. Its rules are
//! our own. Like the target, it takes the new schedule and returns a bool.
use super::Schedule;

#[inline(never)]
pub(crate) fn valid(new: &Schedule) -> bool {
    assert!(!new.stake.rows.is_empty(), "stand-in validator needs a stake row");
    new.referral.is_finite()
        && new.burn >= 0.0
        && new.tiers.vip.windows(2).all(|pair| pair[0].cutoff < pair[1].cutoff)
        && new.weights.map.len() < 9
}
