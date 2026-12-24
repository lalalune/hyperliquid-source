// SPDX-License-Identifier: MIT
//! The three discounts, as in RE-004-node115-stake-delta and RE-004-node115-referral-volume.
use crate::types::*;
use crate::volumes::{Rows, TokenVolumes};
use base::report_overflow;
use std::panic::Location;

struct Activity {
    volume: u64,
    staked: f64,
    scale: f64,
}

/// Summing with a fold, rather than a loop, fixes the register holding the row.
fn total(rows: Rows<'_>) -> u64 {
    rows.fold(0u64, |volume, (_, value)| {
        match volume.checked_add(value.cumulative) {
            Some(sum) => sum,
            None => {
                report_overflow(0, Location::caller());
                volume.saturating_add(value.cumulative)
            }
        }
    })
}

impl Tracker {
    /// Last row before the first minimum above `staked`. A NaN minimum does
    /// not stop the scan.
    fn discount(&self, staked: f64) -> f64 {
        let mut selected = 0.0;
        for (minimum, discount) in &self.tiers {
            if *minimum > staked {
                break;
            }
            selected = *discount;
        }
        selected
    }

    fn staked(&self, address: &Address) -> f64 {
        if *address == Address([0xff; 20]) || *address == Address([0xfe; 20]) {
            return 0.0;
        }
        match self.users.get(address) {
            Some(User { state: Some(s), .. }) => s.staked,
            _ => 0.0,
        }
    }

    fn activity(&self, address: &Address, volume: impl FnOnce(&TokenVolumes) -> u64) -> Activity {
        let Some(user) = self.users.get(address) else {
            return Activity {
                volume: 0,
                staked: 0.0,
                scale: 1.0,
            };
        };
        let volume = volume(&user.volumes);
        let (staked, scale) = match &user.state {
            Some(s) => (s.staked, s.scale),
            None => (0.0, 1.0),
        };
        Activity {
            volume,
            staked,
            scale,
        }
    }

    fn user_discount(&self, address: &Address) -> f64 {
        self.discount(self.staked(address))
    }

    /// #115 0x3c154d0. None when the market byte is nonzero or the first
    /// address has no discount. Otherwise a nonnegative scaled difference.
    #[inline(never)]
    pub fn incremental_discount(&self, staker: Address, user: Address, market: u8) -> Option<f64> {
        if market != 0 {
            return None;
        }
        let discount = self.user_discount(&staker);
        if discount == 0.0 {
            return None;
        }
        // The total is discarded. Its carry report is still observable.
        let activity = self.activity(&user, |v| total(v.entries_by_call()));
        let _ = activity.volume;
        let own = self.discount(activity.staked);
        Some(activity.scale * (discount - own).max(0.0))
    }

    /// #115 0x3c15810. Zero once the second address's ledger total reaches
    /// the cutoff, on either market.
    #[inline(never)]
    pub fn referrer_fraction(&self, referrer: Address, user: Address, market: u8) -> f64 {
        let activity = self.activity(&user, |v| total(v.entries_in_place()));
        if activity.volume >= 100_000_000_000 {
            return 0.0;
        }
        if market != 0 {
            return self.spot_fraction;
        }
        let discount = self.user_discount(&referrer);
        if discount > 0.0 {
            (activity.scale * (discount - self.discount(activity.staked))).max(0.0)
        } else {
            0.0
        }
    }
}

impl Tracker {
    #[inline(never)]
    pub fn active_discount(&self, address: &Address) -> f64 {
        let Some(user) = self.users.get(address) else {
            return 0.0;
        };
        if user.referrer.is_none() {
            return 0.0;
        }
        let mut total = 0u64;
        for (_, value) in user.volumes.entries() {
            total = match total.checked_add(value.cumulative) {
                Some(sum) => sum,
                None => {
                    report_overflow(0, Location::caller());
                    total.saturating_add(value.cumulative)
                }
            };
        }
        if total < 2_500_000_000 {
            self.rate
        } else {
            0.0
        }
    }
}
