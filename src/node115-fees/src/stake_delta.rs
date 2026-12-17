//! Differences between two addresses' staking discounts at #115 0x3c154d0
//! and 0x3c15810. The discount selected by the first address is reduced by
//! the second address's own discount and scaled by the second address's fee
//! scale. The two callers differ in their volume cutoff and spot behavior.
use super::referral_volume::{Rows, TokenVolumes};
use super::volume_fold::report_overflow;
use std::collections::HashMap;

type Address = [u8; 20];

/// Cached state words consulted here. `staked` is at +0x28 of the user row
/// and `scale` at +0x78.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct StakeState {
    before: [u64; 4],
    pub staked: f64,
    between: [u64; 9],
    pub scale: f64,
}

impl StakeState {
    pub fn new(staked: f64, scale: f64) -> Self {
        Self {
            staked,
            scale,
            ..Self::default()
        }
    }
}

#[repr(C)]
pub struct StakeUser {
    pub state: Option<StakeState>,
    before: [u64; 4],
    pub volumes: TokenVolumes,
}

impl StakeUser {
    pub fn new(state: Option<StakeState>, volumes: TokenVolumes) -> Self {
        Self {
            state,
            before: [0; 4],
            volumes,
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct StakeTracker {
    before: [u64; 6],
    /// Ascending (minimum stake, discount) rows.
    pub tiers: Vec<(f64, f64)>,
    between: [u64; 9],
    /// Returned unscaled for a nonzero market byte by `referrer_fraction`.
    pub spot_fraction: f64,
    after: [u64; 3],
    pub users: HashMap<Address, StakeUser>,
}

#[inline(never)]
fn lookup<'a>(users: &'a HashMap<Address, StakeUser>, address: &Address) -> Option<&'a StakeUser> {
    users.get(address)
}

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
                report_overflow(0);
                volume.saturating_add(value.cumulative)
            }
        }
    })
}

impl StakeTracker {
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
        if *address == [0xff; 20] || *address == [0xfe; 20] {
            return 0.0;
        }
        match lookup(&self.users, address) {
            Some(StakeUser { state: Some(s), .. }) => s.staked,
            _ => 0.0,
        }
    }

    fn activity(&self, address: &Address, volume: impl FnOnce(&TokenVolumes) -> u64) -> Activity {
        let Some(user) = lookup(&self.users, address) else {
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
    pub fn incremental_discount(
        &self,
        staker: &Address,
        user: &Address,
        market: u8,
    ) -> Option<f64> {
        if market != 0 {
            return None;
        }
        let discount = self.user_discount(staker);
        if discount == 0.0 {
            return None;
        }
        // The total is discarded. Its carry report is still observable.
        let activity = self.activity(user, |v| total(v.entries_by_call()));
        let _ = activity.volume;
        let own = self.discount(activity.staked);
        Some(activity.scale * (discount - own).max(0.0))
    }

    /// #115 0x3c15810. Zero once the second address's ledger total reaches
    /// the cutoff, on either market.
    pub fn referrer_fraction(&self, referrer: &Address, user: &Address, market: u8) -> f64 {
        let activity = self.activity(user, |v| total(v.entries_in_place()));
        if activity.volume >= 100_000_000_000 {
            return 0.0;
        }
        if market != 0 {
            return self.spot_fraction;
        }
        let discount = self.user_discount(referrer);
        if discount > 0.0 {
            (activity.scale * (discount - self.discount(activity.staked))).max(0.0)
        } else {
            0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::referral_volume::TokenVolume;
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::offset_of;

    const A: Address = [1; 20];
    const B: Address = [2; 20];

    fn row(state: Option<StakeState>) -> StakeUser {
        StakeUser::new(state, TokenVolumes::Tree(BTreeMap::new()))
    }

    fn tracker(a: Option<StakeState>, b: Option<StakeState>) -> StakeTracker {
        let mut t = StakeTracker {
            tiers: vec![(10.0, 0.05), (100.0, 0.1), (1000.0, 0.4)],
            ..Default::default()
        };
        t.users.insert(A, row(a));
        t.users.insert(B, row(b));
        t
    }

    #[test]
    fn offsets() {
        assert_eq!(offset_of!(StakeTracker, tiers), 0x30);
        assert_eq!(offset_of!(StakeTracker, spot_fraction), 0x90);
        assert_eq!(offset_of!(StakeTracker, users), 0xb0);
        assert_eq!(offset_of!(StakeUser, volumes), 0xa0);
        assert_eq!(8 + offset_of!(StakeState, staked), 0x28);
        assert_eq!(8 + offset_of!(StakeState, scale), 0x78);
    }

    #[test]
    fn tier_equality_and_scale() {
        let staked = |x| Some(StakeState::new(x, 0.5));
        for (a, b, want) in [
            (9.0, 0.0, None),
            (10.0, 0.0, Some(0.5 * 0.05)),
            (99.0, 10.0, Some(0.0)),
            (100.0, 10.0, Some(0.5 * (0.1 - 0.05))),
            (1e9, 100.0, Some(0.5 * (0.4 - 0.1))),
            (10.0, 1000.0, Some(0.0)),
        ] {
            let t = tracker(staked(a), staked(b));
            assert_eq!(t.incremental_discount(&A, &B, 0), want);
            for market in [1, 2, 255] {
                assert_eq!(t.incremental_discount(&A, &B, market), None);
            }
        }
    }

    #[test]
    fn missing_rows_use_unit_scale_and_system_addresses_have_no_stake() {
        let mut t = tracker(Some(StakeState::new(100.0, 0.25)), None);
        assert_eq!(t.incremental_discount(&A, &B, 0), Some(0.1));
        assert_eq!(t.incremental_discount(&A, &[3; 20], 0), Some(0.1));
        assert_eq!(t.incremental_discount(&[3; 20], &A, 0), None);
        for byte in [0xfe, 0xff] {
            t.users
                .insert([byte; 20], row(Some(StakeState::new(1e9, 1.0))));
            assert_eq!(t.incremental_discount(&[byte; 20], &B, 0), None);
            // The second address has no such exemption.
            assert_eq!(t.incremental_discount(&A, &[byte; 20], 0), Some(0.0));
        }
    }

    #[test]
    fn nan_minimum_is_passed_and_an_empty_table_has_no_result() {
        let mut t = tracker(Some(StakeState::new(50.0, 1.0)), None);
        t.tiers = vec![(f64::NAN, 0.2), (60.0, 0.9)];
        assert_eq!(t.incremental_discount(&A, &B, 0), Some(0.0));
        t.tiers.clear();
        assert_eq!(t.incremental_discount(&A, &B, 0), None);
    }

    #[test]
    fn volume_carry_does_not_change_the_result() {
        let rows = [(1, u64::MAX), (2, 1), (3, 5)];
        let rows = rows.map(|(k, v)| (k, TokenVolume::new(v)));
        for volumes in [
            TokenVolumes::Deque(VecDeque::from(rows)),
            TokenVolumes::Tree(BTreeMap::from(rows)),
        ] {
            let mut t = tracker(Some(StakeState::new(100.0, 1.0)), None);
            let user = StakeUser::new(Some(StakeState::new(10.0, 2.0)), volumes);
            assert_eq!(total(user.volumes.entries_in_place()), u64::MAX);
            t.users.insert(B, user);
            assert_eq!(t.incremental_discount(&A, &B, 0), Some(2.0 * (0.1 - 0.05)));
        }
    }

    #[test]
    fn fraction_cutoff_precedes_market_selection() {
        for (sum, open) in [
            (99_999_999_999, true),
            (100_000_000_000, false),
            (100_000_000_001, false),
            (u64::MAX, false),
        ] {
            let rows = [(1, sum - 1), (2, 1)].map(|(k, v)| (k, TokenVolume::new(v)));
            for volumes in [
                TokenVolumes::Deque(VecDeque::from(rows)),
                TokenVolumes::Tree(BTreeMap::from(rows)),
            ] {
                let mut t = tracker(Some(StakeState::new(100.0, 1.0)), None);
                t.spot_fraction = 0.3;
                let user = StakeUser::new(Some(StakeState::new(10.0, 2.0)), volumes);
                t.users.insert(B, user);
                let perp = 2.0 * (0.1 - 0.05);
                assert_eq!(
                    t.referrer_fraction(&A, &B, 0),
                    if open { perp } else { 0.0 }
                );
                assert_eq!(t.referrer_fraction(&A, &B, 1), if open { 0.3 } else { 0.0 });
            }
        }
    }

    #[test]
    fn fraction_defaults_and_nonpositive_discounts() {
        let mut t = tracker(Some(StakeState::new(100.0, 0.25)), None);
        t.spot_fraction = -1.0;
        assert_eq!(t.referrer_fraction(&A, &[3; 20], 0), 0.1);
        assert_eq!(t.referrer_fraction(&[3; 20], &[4; 20], 255), -1.0);
        assert_eq!(t.referrer_fraction(&[3; 20], &A, 0), 0.0);
        for byte in [0xfe, 0xff] {
            t.users
                .insert([byte; 20], row(Some(StakeState::new(1e9, 1.0))));
            assert_eq!(t.referrer_fraction(&[byte; 20], &B, 0), 0.0);
        }
        for discount in [-0.5, f64::NAN] {
            t.tiers = vec![(0.0, discount)];
            assert_eq!(t.referrer_fraction(&A, &B, 0), 0.0);
        }
    }
}
