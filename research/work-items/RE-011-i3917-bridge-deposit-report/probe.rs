//! Deposit report membership on the two native SmallMap representations.
//! The logical tracker in bridge::deposit_votes uses BTreeMap at both levels.
use bridge::{small_map::SmallMap, DepositVotePayload};

/// Same order and tag domain as Node115BridgeEvent. A plain u8 changes
/// the generated outer key comparisons, even though the row size agrees.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventKey {
    pub block_number: u64,
    pub t: u64,
    pub event: Event,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}

// Only the size and alignment of the voter pair affect this lookup.
pub struct Voters {
    pub validators: SmallMap<[u8; 32], ()>,
    pub members: SmallMap<[u8; 20], ()>,
}

pub struct Entry {
    pub decision: Option<DepositVotePayload>,
    pub reports: SmallMap<DepositVotePayload, Voters>,
}

pub struct Tracker {
    pub name: String,
    pub entries: SmallMap<EventKey, Entry>,
    pub policy: [f64; 2],
}

/// A finished event can still accept a vote if this exact report exists.
#[no_mangle]
pub fn has_report(tracker: &Tracker, key: &EventKey, report: &DepositVotePayload) -> bool {
    let reports = match &tracker.entries {
        SmallMap::Flat(rows) => rows
            .binary_search_by(|row| row.0.cmp(key))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|row| &row.1.reports),
        SmallMap::Tree(tree) => tree.get(key).map(|row| &row.reports),
    };
    match reports {
        None => false,
        Some(SmallMap::Flat(rows)) => rows.binary_search_by(|row| row.0.cmp(report)).is_ok(),
        Some(SmallMap::Tree(tree)) => tree.contains_key(report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn map<K: Ord, V>(tree: bool, rows: Vec<(K, V)>) -> SmallMap<K, V> {
        if tree {
            return SmallMap::Tree(rows.into_iter().collect());
        }
        let mut ring = VecDeque::with_capacity(rows.len());
        // Start the sorted run at the last slot to exercise both slices.
        for row in rows.into_iter().rev() {
            if ring.is_empty() {
                ring.push_back(row)
            } else {
                ring.push_front(row)
            }
        }
        assert!(!ring.as_slices().1.is_empty());
        SmallMap::Flat(ring)
    }

    fn key(index: u64) -> EventKey {
        EventKey {
            block_number: 1,
            t: 2,
            event: Event::Deposit,
            log_index: index,
            tx_hash: [9; 32],
        }
    }

    fn report(usd: u64) -> DepositVotePayload {
        DepositVotePayload { user: [7; 20], usd }
    }

    fn voters() -> Voters {
        Voters {
            validators: SmallMap::Flat(VecDeque::new()),
            members: SmallMap::Flat(VecDeque::new()),
        }
    }

    #[test]
    fn membership_uses_both_keys_and_ignores_decision() {
        for outer in [false, true] {
            for inner in [false, true] {
                let entry = |n| Entry {
                    decision: Some(report(17)),
                    reports: map(
                        inner,
                        vec![(report(n), voters()), (report(u64::MAX), voters())],
                    ),
                };
                let tracker = Tracker {
                    entries: map(outer, vec![(key(0), entry(0)), (key(2), entry(1))]),
                    name: String::new(),
                    policy: [0.0; 2],
                };
                assert!(has_report(&tracker, &key(0), &report(0)));
                assert!(has_report(&tracker, &key(2), &report(u64::MAX)));
                assert!(!has_report(&tracker, &key(1), &report(0)));
                assert!(!has_report(&tracker, &key(2), &report(0)));
                assert!(!has_report(&tracker, &key(0), &report(17)));
                let mut changed = report(0);
                changed.user[19] ^= 1;
                assert!(!has_report(&tracker, &key(0), &changed));
                let mut other = key(0);
                other.tx_hash[31] ^= 1;
                assert!(!has_report(&tracker, &other, &report(0)));
                other = key(0);
                other.event = Event::RequestedValidatorSetUpdateEvent;
                assert!(!has_report(&tracker, &other, &report(0)));
            }
        }
    }

    #[test]
    fn deposit_layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Tracker, entries), 0x18);
        assert_eq!(offset_of!(Entry, reports), 0x28);
        assert_eq!(size_of::<(EventKey, Entry)>(), 0x88);
        assert_eq!(size_of::<(DepositVotePayload, Voters)>(), 0x60);
    }
}
