//! Cached fee selection at #115 0x3c18260. The cache can contain a user
//! without a populated fee state. Its backing map is local to this model.
use std::collections::HashMap;
use std::num::NonZeroU32;

type Address = [u8; 20];

/// Two groups of four rate words with a nonzero trial end marker.
/// The zero marker denotes an absent trial at result offset 0x68.
#[derive(Clone, Debug, PartialEq)]
pub struct CachedTrial {
    pub effective: (f64, f64, f64, f64),
    pub requested: (f64, f64, f64, f64),
    pub end: NonZeroU32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CachedFeeState {
    /// Four schedule rates followed by the cached fifth word (zero on fallback).
    pub rates: (f64, f64, f64, f64, f64),
    pub trial: Option<CachedTrial>,
    pub scale: f64,
}

/// Projection of the tracker through the start of its user map. The two
/// uninterpreted parts of the schedule are never consulted by this operation.
#[repr(C)]
#[derive(Default)]
pub struct FeeStateCache {
    before_rates: [u64; 13],
    pub base: [f64; 4],
    after_rates: [u64; 5],
    pub users: HashMap<Address, Option<CachedFeeState>>,
}

#[inline(never)]
fn lookup<'a>(
    users: &'a HashMap<Address, Option<CachedFeeState>>,
    address: &Address,
) -> Option<&'a Option<CachedFeeState>> {
    users.get(address)
}

impl FeeStateCache {
    pub fn user_fee_state(&self, address: &Address) -> CachedFeeState {
        if *address == [0xff; 20] || *address == [0xfe; 20] {
            return CachedFeeState {
                trial: None,
                scale: 0.0,
                rates: (0.0, 0.0, 0.0, 0.0, 0.0),
            };
        }
        if let Some(Some(state)) = lookup(&self.users, address) {
            return state.clone();
        }
        let [a, b, c, d] = self.base;
        CachedFeeState {
            rates: (a, b, c, d, 0.0),
            trial: None,
            scale: 1.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn tracker_and_return_offsets() {
        assert_eq!(offset_of!(FeeStateCache, base), 0x68);
        assert_eq!(offset_of!(FeeStateCache, users), 0xb0);
        assert_eq!(offset_of!(CachedFeeState, rates), 0);
        assert_eq!(offset_of!(CachedFeeState, trial), 0x28);
        assert_eq!(offset_of!(CachedTrial, end), 0x40);
        assert_eq!(offset_of!(CachedFeeState, scale), 0x70);
        assert_eq!(size_of::<CachedFeeState>(), 0x78);
    }

    fn populated() -> CachedFeeState {
        CachedFeeState {
            rates: (1., 2., 3., 4., 5.),
            trial: Some(CachedTrial {
                effective: (6., 7., 8., 9.),
                requested: (10., 11., 12., 13.),
                end: NonZeroU32::MAX,
            }),
            scale: 0.75,
        }
    }

    #[test]
    fn both_exemptions_override_cached_rates_and_trial() {
        let mut table = FeeStateCache {
            base: [1.; 4],
            ..Default::default()
        };
        for byte in [0xfe, 0xff] {
            let key = [byte; 20];
            table.users.insert(key, Some(populated()));
            assert_eq!(
                table.user_fee_state(&key),
                CachedFeeState {
                    rates: (0., 0., 0., 0., 0.),
                    trial: None,
                    scale: 0.,
                }
            );
            for at in 0..20 {
                let mut near = key;
                near[at] ^= 1;
                table.users.insert(near, Some(populated()));
                assert_eq!(table.user_fee_state(&near), populated());
            }
        }
    }

    #[test]
    fn absent_and_uninitialized_fall_back_but_cached_no_trial_keeps_scale() {
        let mut table = FeeStateCache {
            base: [4., 3., 2., 1.],
            ..Default::default()
        };
        let key = [0; 20];
        let fallback = CachedFeeState {
            rates: (4., 3., 2., 1., 0.),
            trial: None,
            scale: 1.,
        };
        assert_eq!(table.user_fee_state(&key), fallback);
        table.users.insert(key, None);
        assert_eq!(table.user_fee_state(&key), fallback);
        let cached = CachedFeeState {
            trial: None,
            ..populated()
        };
        table.users.insert(key, Some(cached.clone()));
        assert_eq!(table.user_fee_state(&key), cached);
    }
}
