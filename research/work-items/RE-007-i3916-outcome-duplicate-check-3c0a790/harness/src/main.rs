#![forbid(unsafe_code)]
//! Clean-room MIT reconstruction of Node #115 `risk` FDE `0x3c0a790..0x3c0ab23` (915 B):
//! `OutcomeTracker::check_new_standalone_outcome` (rejects a new standalone outcome whose
//! name and description both match an existing non-standalone outcome in `self.outcomes`).

use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    C0,
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
    C7,
    Unknown,
    C9,
}

#[repr(u16)]
#[derive(Debug, PartialEq, Eq)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Static(&'static str) = 0x191,
    Sub(Code) = 0x193,
    Last = 0x1a1,
}

/// 144-byte (`0x90 B`), 16-byte aligned outcome row; in `IndexMap<u64, Outcome>`,
/// `Bucket<u64, Outcome>` has size `0xa0 B` with value at `+0x00`, hash at `+0x90`,
/// and key at `+0x98`, placing `name` at `+0x40` (`ptr +0x48`, `len +0x50`) and
/// `description` at `+0x58` (`ptr +0x60`, `len +0x68`).
#[repr(C)]
#[derive(Default, Clone)]
pub struct Outcome {
    pub wide: u128,
    pub head: [u64; 6],
    pub name: String,
    pub description: String,
    pub tail: [u64; 4],
}

#[repr(C)]
#[derive(Default, Clone)]
pub struct Question {
    pub name: String,
    pub description: String,
    pub fallback: u64,
    pub outcomes: BTreeSet<u64>,
    pub settled: BTreeSet<u64>,
}

#[repr(C)]
pub struct OutcomeSpec {
    pub name: String,
    pub description: String,
}

#[repr(C)]
#[derive(Default)]
pub struct Registry {
    pub ids: IndexMap<u64, u64>,
    pub standalone: IndexMap<u64, u64>,
    pub outcomes: IndexMap<u64, Outcome>,
    pub questions: IndexMap<u64, Question>,
}

impl Registry {
    #[inline]
    fn get_outcome(outcomes: &IndexMap<u64, Outcome>, id: u64) -> Option<&Outcome> {
        outcomes.get(&id)
    }

    /// Target: Node #115 `0x3c0a790..0x3c0ab23` (915 B).
    #[inline(never)]
    pub fn check_new_standalone_outcome(&self, new: &OutcomeSpec) -> Result<(), RiskError> {
        let (name, description) = (new.name.as_str(), new.description.as_str());
        let outcomes = &self.outcomes;
        let ids: BTreeSet<u64> = outcomes.keys().copied().collect();
        if ids.iter().copied().any(|id| {
            !self.standalone.contains_key(&id)
                && Self::get_outcome(outcomes, id)
                    .is_some_and(|o| o.name == name && o.description == description)
        }) {
            return Err(RiskError::Static("duplicate standalone outcome"));
        }
        Ok(())
    }

    #[inline(never)]
    pub fn check_new_question(&self, new: &OutcomeSpec) -> Result<(), RiskError> {
        let (name, description) = (new.name.as_str(), new.description.as_str());
        let ids: BTreeSet<u64> = self.questions.keys().copied().collect();
        let questions = &self.questions;
        if ids
            .iter()
            .any(|id| questions.get(id).is_some_and(|q| q.name == name && q.description == description))
        {
            return Err(RiskError::Static("duplicate question"));
        }
        Ok(())
    }
}

#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<u64, V>, k: &u64) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

#[inline(never)]
fn drain_set_1(s: BTreeSet<u64>) -> u64 {
    let mut it = s.into_iter();
    let a = it.next().unwrap_or(0);
    drop(it);
    a
}

#[inline(never)]
fn drain_set_2(s: BTreeSet<u64>) -> u64 {
    let mut it = s.into_iter();
    let a = it.next_back().unwrap_or(0);
    drop(it);
    a
}

#[inline(never)]
fn drain_set_3(s: BTreeSet<u64>) {
    let mut it = s.into_iter();
    black_box(it.next());
    drop(it);
}

fn main() {
    macro_rules! users {
        ($($v:ty),*) => {
            $(exercise(black_box(&mut IndexMap::<u64, $v>::new()), black_box(&42u64));)*
        };
    }
    users!(
        Outcome,
        Question,
        u64,
        [u64; 1],
        [u64; 2],
        [u64; 4],
        (String, [u64; 1]),
        (Vec<u64>, [u64; 1]),
        (bool, [u64; 3])
    );
    black_box(drain_set_1(black_box(BTreeSet::new())));
    black_box(drain_set_2(black_box(BTreeSet::new())));
    drain_set_3(black_box(BTreeSet::new()));
    black_box(
        Registry::check_new_standalone_outcome as fn(&Registry, &OutcomeSpec) -> Result<(), RiskError>,
    );
    black_box(Registry::check_new_question as fn(&Registry, &OutcomeSpec) -> Result<(), RiskError>);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_outcome(name: &str, desc: &str) -> Outcome {
        Outcome {
            name: name.to_string(),
            description: desc.to_string(),
            ..Outcome::default()
        }
    }

    #[test]
    fn layout_matches_node115_offsets() {
        assert_eq!(std::mem::size_of::<Outcome>(), 0x90);
        assert_eq!(std::mem::align_of::<Outcome>(), 16);
        assert_eq!(std::mem::offset_of!(Outcome, name), 0x40);
        assert_eq!(std::mem::offset_of!(Outcome, description), 0x58);
        assert_eq!(std::mem::offset_of!(Registry, standalone), 0x48);
        assert_eq!(std::mem::offset_of!(Registry, outcomes), 0x90);
    }

    #[test]
    fn rejects_duplicate_non_standalone_outcome() {
        let mut reg = Registry::default();
        reg.outcomes.insert(1, mk_outcome("BTC > 100k", "Resolves Yes if BTC > 100k"));
        reg.outcomes.insert(2, mk_outcome("ETH > 5k", "Resolves Yes if ETH > 5k"));
        let dup = OutcomeSpec {
            name: "ETH > 5k".to_string(),
            description: "Resolves Yes if ETH > 5k".to_string(),
        };
        assert_eq!(
            reg.check_new_standalone_outcome(&dup),
            Err(RiskError::Static("duplicate standalone outcome"))
        );
    }

    #[test]
    fn skips_outcomes_present_in_standalone_map() {
        let mut reg = Registry::default();
        reg.outcomes.insert(7, mk_outcome("SOL > 300", "By EOY"));
        reg.standalone.insert(7, 99);
        let spec = OutcomeSpec {
            name: "SOL > 300".to_string(),
            description: "By EOY".to_string(),
        };
        assert_eq!(reg.check_new_standalone_outcome(&spec), Ok(()));
    }

    #[test]
    fn allows_partial_name_or_description_match_and_empty_registry() {
        let mut reg = Registry::default();
        let spec = OutcomeSpec {
            name: "HYPE > 50".to_string(),
            description: "By Q4".to_string(),
        };
        assert_eq!(reg.check_new_standalone_outcome(&spec), Ok(()));
        reg.outcomes.insert(10, mk_outcome("HYPE > 50", "By Q3"));
        reg.outcomes.insert(11, mk_outcome("HYPE > 40", "By Q4"));
        assert_eq!(reg.check_new_standalone_outcome(&spec), Ok(()));
    }
}
