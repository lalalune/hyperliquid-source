//! Referral eligibility at #115 0x3c17390. The two containers are alternative
//! representations of the same ledger. No conversion policy is inferred.
use super::volume_fold::report_overflow;
use std::collections::{btree_map, vec_deque, BTreeMap, HashMap, VecDeque};

type Address = [u8; 20];

/// Projection of the 48-byte value returned by the tree iterator.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct TokenVolume {
    pub cumulative: u64,
    other_words: [u64; 5],
}

impl TokenVolume {
    pub fn new(cumulative: u64) -> Self {
        Self {
            cumulative,
            ..Self::default()
        }
    }
}

pub enum TokenVolumes {
    Deque(VecDeque<(u64, TokenVolume)>),
    Tree(BTreeMap<u64, TokenVolume>),
}

enum Entries<'a> {
    Deque(vec_deque::Iter<'a, (u64, TokenVolume)>),
    Tree(btree_map::Iter<'a, u64, TokenVolume>),
}

/// Keep the public traversal independent of the two backing iterators.
/// This boundary reproduces the tree tag transfer before the spans join.
pub(super) struct Rows<'a>(Entries<'a>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

/// Local forwarder to the shared tree iterator at 0x37c6220.
#[inline(never)]
fn tree_next<'a>(
    rows: &mut btree_map::Iter<'a, u64, TokenVolume>,
) -> Option<(&'a u64, &'a TokenVolume)> {
    rows.next()
}

/// The fold at 0x3c154d0 reaches the ring iterator through 0x4561f70.
fn ring(rows: &VecDeque<(u64, TokenVolume)>) -> vec_deque::Iter<'_, (u64, TokenVolume)> {
    rows.iter()
}

impl TokenVolumes {
    /// Same traversal, always merged into the caller as at 0x3c15810.
    #[inline(always)]
    pub(super) fn entries_in_place(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(d.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }

    #[inline(always)]
    pub(super) fn entries_by_call(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(ring(d)),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }

    fn entries(&self) -> Rows<'_> {
        Rows(match self {
            Self::Deque(d) => Entries::Deque(d.iter()),
            Self::Tree(t) => Entries::Tree(t.iter()),
        })
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a TokenVolume);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(key, value)| (key, value)),
            Self::Tree(t) => tree_next(t),
        }
    }
}

/// Only the ledger and the presence byte are read by this selector.
#[repr(C)]
pub struct ReferralUser {
    before: [u64; 20],
    pub volumes: TokenVolumes,
    between: u32,
    pub referred: bool,
}

impl ReferralUser {
    pub fn new(volumes: TokenVolumes, referred: bool) -> Self {
        Self {
            before: [0; 20],
            volumes,
            between: 0,
            referred,
        }
    }
}

/// Projection through the user lookup. HashMap supplies the lookup contract.
#[repr(C)]
#[derive(Default)]
pub struct ReferralTracker {
    before: [u64; 17],
    pub rate: f64,
    between: [u64; 4],
    pub users: HashMap<Address, ReferralUser>,
}

#[inline(never)]
fn lookup<'a>(
    users: &'a HashMap<Address, ReferralUser>,
    address: &Address,
) -> Option<&'a ReferralUser> {
    users.get(address)
}

impl ReferralTracker {
    pub fn active_discount(&self, address: &Address) -> f64 {
        let Some(user) = lookup(&self.users, address) else {
            return 0.0;
        };
        if !user.referred {
            return 0.0;
        }
        let mut total = 0u64;
        for (_, value) in user.volumes.entries() {
            total = match total.checked_add(value.cumulative) {
                Some(sum) => sum,
                None => {
                    report_overflow(0);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn selector_offsets() {
        assert_eq!(offset_of!(ReferralTracker, users), 0xb0);
        assert_eq!(offset_of!(ReferralTracker, rate), 0x88);
        assert_eq!(offset_of!(ReferralUser, referred), 0xc4);
        assert_eq!(offset_of!(ReferralUser, volumes), 0xa0);
        assert_eq!(size_of::<TokenVolume>(), 48);
        assert_eq!(size_of::<(u64, TokenVolume)>(), 56);
        assert_eq!(size_of::<Entries<'_>>(), 72);
        assert_eq!(size_of::<Rows<'_>>(), 72);
    }

    fn check(volumes: TokenVolumes, eligible: bool) {
        let rate = 0.075;
        let mut tracker = ReferralTracker {
            rate,
            ..Default::default()
        };
        let address = [25; 20];
        assert_eq!(tracker.active_discount(&address), 0.0);
        tracker
            .users
            .insert(address, ReferralUser::new(volumes, false));
        assert_eq!(tracker.active_discount(&address), 0.0);
        tracker.users.get_mut(&address).unwrap().referred = true;
        assert_eq!(
            tracker.active_discount(&address),
            if eligible { rate } else { 0.0 }
        );
    }

    #[test]
    fn both_storage_modes_and_empty_users() {
        check(TokenVolumes::Deque(VecDeque::new()), true);
        check(TokenVolumes::Tree(BTreeMap::new()), true);
        for (sum, ok) in [
            (2_499_999_999, true),
            (2_500_000_000, false),
            (2_500_000_001, false),
        ] {
            // More keys than a single B-tree leaf. Every contribution matters at equality.
            let rows = (0..35).map(|i| (i, TokenVolume::new(if i == 34 { sum - 34 } else { 1 })));
            check(TokenVolumes::Tree(rows.clone().collect()), ok);
            check(TokenVolumes::Deque(rows.collect()), ok);
        }
    }

    #[test]
    fn both_slices_and_carry_are_observable() {
        for (first, last, ok) in [
            (2_499_999_998, 1, true),
            (2_499_999_999, 1, false),
            (u64::MAX, 1, false),
        ] {
            let mut rows = VecDeque::with_capacity(4);
            for k in 0..rows.capacity() {
                rows.push_back((k as u64, TokenVolume::default()));
            }
            rows.pop_front();
            rows.front_mut().unwrap().1.cumulative = first;
            rows.push_back((99, TokenVolume::new(last)));
            assert!(!rows.as_slices().1.is_empty());
            check(TokenVolumes::Tree(rows.iter().copied().collect()), ok);
            check(TokenVolumes::Deque(rows), ok);
        }
    }
}
