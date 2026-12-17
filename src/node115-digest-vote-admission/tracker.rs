//! Normal insertion route through selection, before history inspection.
//! The returned support image belongs to the instant of selection.
use crate::support::{Payload, SupportMap};
use crate::{Admission, Candidate, Digest, HeightEntry, Key20, Key32, Voter, decide};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Support {
    pub long: SupportMap<Key32>,
    pub short: SupportMap<Key20>,
}

impl Default for Support {
    fn default() -> Self {
        Self {
            long: SupportMap::Flat(Default::default()),
            short: SupportMap::Flat(Default::default()),
        }
    }
}

impl<K: Copy + Ord> SupportMap<K> {
    fn keys(&self) -> BTreeSet<K> {
        match self {
            Self::Flat(rows) => rows.iter().map(|r| r.key).collect(),
            Self::Tree(rows) => rows.keys().copied().collect(),
        }
    }

    fn contains(&self, key: &K) -> bool {
        match self {
            Self::Flat(rows) => rows.binary_search_by_key(key, |row| row.key).is_ok(),
            Self::Tree(rows) => rows.contains_key(key),
        }
    }
}

impl Support {
    pub fn members(&self) -> Candidate {
        Candidate {
            keys32: self.long.keys(),
            keys20: self.short.keys(),
        }
    }
}

pub type History = BTreeMap<u64, HeightEntry<Support>>;

pub struct Vote {
    pub height: u64,
    pub digest: Digest,
    /// The bool in each pair is the separately resolved eligibility result.
    pub long: Option<(Key32, bool)>,
    pub short: Option<(Key20, bool)>,
    pub payload: Payload,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Update {
    pub admissions: [Option<Admission>; 2],
    pub selection: Option<(Digest, Support)>,
}

/// Supply the same support predicate and context throughout this vote.
/// Valid maps, successful allocation and resolved eligibility are assumed.
pub fn record(
    history: &mut History,
    vote: Vote,
    mut supported: impl FnMut(&Candidate) -> bool,
) -> Update {
    let mut result = Update {
        admissions: [None; 2],
        selection: None,
    };
    let keys = [
        vote.long.map(|(k, e)| (Voter::Key32(k), e)),
        vote.short.map(|(k, e)| (Voter::Key20(k), e)),
    ];
    for (slot, key) in result.admissions.iter_mut().zip(keys) {
        let Some((voter, eligible)) = key else {
            continue;
        };
        let decision = decide(
            history,
            vote.height,
            vote.digest,
            eligible,
            |support| match voter {
                Voter::Key32(k) => support.long.contains(&k),
                Voter::Key20(k) => support.short.contains(&k),
            },
        );
        *slot = Some(decision);
        if !matches!(
            decision,
            Admission::ExistingCandidate | Admission::AdmitNew { .. }
        ) {
            continue;
        }
        let height = history.entry(vote.height).or_default();
        let support = height.candidates.entry(vote.digest).or_default();
        let skip = height.selected.is_some() || supported(&support.members());
        // Both insertion results are dead at 0x28b4162, including replacements.
        match voter {
            Voter::Key32(k) => support.long.insert(k, vote.payload.clone()),
            Voter::Key20(k) => support.short.insert(k, vote.payload.clone()),
        };
        if !skip && supported(&support.members()) {
            height.selected = Some(vote.digest);
            result.selection = Some((vote.digest, support.clone()));
        }
    }
    result
}
