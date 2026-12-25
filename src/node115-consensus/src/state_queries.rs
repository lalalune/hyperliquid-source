//! Queries the consensus timer makes against the validator histories.
//!
//! Node #115 0x2e1b5a0, 0x2e11140 and 0x2e19800. Each treats a failed history
//! lookup as an ordinary negative answer and drops the error.
use std::collections::BTreeSet;

use crate::round_progression::{Address, JailedHistory, ProposerProvider};
use crate::voting::VoteMembership;

/// Whether `address` proposes `round`, 0x2e1b5a0. False if selection fails. The round is state
/// +0xae0 (0x2e1b5b2), and the histories are read at `history_round`, state +0x760 (0x2e1b5b9).
pub fn is_proposer<P: ProposerProvider>(
    provider: &P,
    round: u64,
    history_round: u64,
    address: &Address,
) -> bool {
    provider.proposer_from_histories(round, history_round).as_ref() == Some(address)
}

/// Whether `address` is in the stake map of `round`, 0x2e11140. False if the history has no map.
pub fn is_validator<V: VoteMembership>(stakes: &V, round: u64, address: &Address) -> bool {
    stakes.membership(round, address).unwrap_or(false)
}

/// What the timer keeps of the state, 0x2e19800. `lookup_round` is state +0x380 and
/// `high_qc_round` is state +0x750, inside the certificate at +0x720.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observed {
    pub round: u64,
    pub last_voted_round: u64,
    pub lookup_round: u64,
    pub high_qc_round: u64,
    /// `None` if the jailed lookup failed, unlike an empty set.
    pub jailed: Option<BTreeSet<Address>>,
}

impl Observed {
    pub fn new(
        round: u64,
        last_voted_round: u64,
        history: &JailedHistory,
        lookup_round: u64,
        high_qc_round: u64,
    ) -> Self {
        let jailed = history
            .lookup(lookup_round)
            .ok()
            .map(|found| found.jailed.clone());
        Self {
            round,
            last_voted_round,
            lookup_round,
            high_qc_round,
            jailed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Address = [7; 20];

    struct Schedule(Option<Address>);
    impl ProposerProvider for Schedule {
        fn proposer_for_round(&self, _: u64) -> Option<Address> {
            self.0
        }
    }
    struct Missing;
    impl VoteMembership for Missing {
        fn membership(&self, _: u64, _: &Address) -> Option<bool> {
            None
        }
    }

    #[test]
    fn proposer_needs_all_twenty_bytes_and_a_selection() {
        assert!(is_proposer(&Schedule(Some(ME)), 1, 1, &ME));
        assert!(!is_proposer(&Schedule(None), 1, 1, &ME));
        for i in 0..20 {
            let mut other = ME;
            other[i] ^= 1;
            assert!(!is_proposer(&Schedule(Some(other)), 1, 1, &ME), "byte {i}");
        }
    }

    #[test]
    fn proposer_comes_from_the_histories_at_the_history_round() {
        let (old, new) = ([1; 20], [2; 20]);
        let history = crate::proposer::ProposerScheduleHistory {
            jailed_snapshots: vec![(0, vec![])],
            stake_snapshots: vec![(0, vec![(old, 1)]), (1800, vec![(new, 1)])],
            ..Default::default()
        };
        // Read at 1999 the histories give snapshot 0. Read at 2000, or at the asked round 2002,
        // they give snapshot 1800.
        for (history_round, leader) in [(1999, old), (2000, new)] {
            for address in [old, new] {
                assert_eq!(
                    is_proposer(&history, 2002, history_round, &address),
                    address == leader,
                    "{history_round}"
                );
            }
        }
    }

    #[test]
    fn a_missing_stake_map_is_not_membership() {
        assert!(is_validator(&BTreeSet::from([ME]), 1, &ME));
        assert!(!is_validator(&BTreeSet::from([[8; 20]]), 1, &ME));
        assert!(!is_validator(&Missing, 1, &ME));
    }

    #[test]
    fn observation_separates_a_failed_lookup_from_an_empty_set() {
        let mut history = JailedHistory::new(0, 0, 10);
        assert_eq!(Observed::new(4, 3, &history, 20, 5).jailed, None);
        history.insert_snapshot(5, BTreeSet::new());
        assert_eq!(
            Observed::new(4, 3, &history, 20, 5).jailed,
            Some(BTreeSet::new())
        );
        history.insert_snapshot(10, BTreeSet::from([ME]));
        assert_eq!(
            Observed::new(4, 3, &history, 20, 5),
            Observed {
                round: 4,
                last_voted_round: 3,
                lookup_round: 20,
                high_qc_round: 5,
                jailed: Some(BTreeSet::from([ME])),
            }
        );
    }
}
