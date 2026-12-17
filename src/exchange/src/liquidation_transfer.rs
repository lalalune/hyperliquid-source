//! How node #115 moves what it takes from a liquidated borrow-lend account to the backstop
//! liquidator: `0x3695880`.

use std::collections::BTreeMap;

use crate::bole_position::{Leg, UserPositions};
use crate::set_bole::SYSTEM_USER;

/// One side of a position, split. Nothing checks that the parts add up to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitLeg {
    /// Added to the liquidator's side. Each of the two words saturates.
    pub taken: Leg,
    /// What the account has afterwards (tag 1), or nothing (tag 0).
    pub kept: Option<Leg>,
}

/// The map at `+0x50` of the plan from `0x36961e0`, by token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitPosition {
    /// No side is tag 2.
    pub borrow: Option<SplitLeg>,
    pub supply: Option<SplitLeg>,
}

/// `0x3695880`. Afterwards `user` has only what the plan keeps: a token or side that the plan does
/// not mention is lost, not left alone. Both accounts get a row if they have none; the target
/// also gives a new row an unused rate window.
pub fn transfer_positions(
    users: &mut BTreeMap<[u8; 20], UserPositions>,
    user: &[u8; 20],
    plan: &BTreeMap<u64, SplitPosition>,
) {
    let mut left = UserPositions::new();
    let liquidator = users.entry(SYSTEM_USER).or_default();
    for (&token, split) in plan {
        if let Some(SplitLeg { taken, kept }) = split.borrow {
            add(&mut liquidator.entry(token).or_default().borrow, taken);
            if let Some(kept) = kept {
                left.entry(token).or_default().borrow = kept;
            }
        }
        if let Some(SplitLeg { taken, kept }) = split.supply {
            add(&mut liquidator.entry(token).or_default().supply, taken);
            if let Some(kept) = kept {
                left.entry(token).or_default().supply = kept;
            }
        }
    }
    *users.entry(*user).or_default() = left;
}

fn add(leg: &mut Leg, taken: Leg) {
    leg.carried = leg.carried.saturating_add(taken.carried);
    leg.shares = leg.shares.saturating_add(taken.shares);
}
