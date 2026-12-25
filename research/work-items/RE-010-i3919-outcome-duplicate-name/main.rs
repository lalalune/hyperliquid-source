//! Clean-room model of the outcome duplicate name and description check at node #115 0x3c0a360 (MIT).
//! Type, field and function names are stand-ins; only the offsets, widths and control flow are evidenced.
#![forbid(unsafe_code)]
use indexmap::map::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Error stand-in: the static-string variant is tag 0x191, the u8-coded variant 0x193, Ok takes 0x1a2.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum ActionError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Code(u8) = 0x193,
    Last = 0x1a1,
}

/// 0x90-byte outcome record, 16-byte aligned (it precedes hash and key in the 0xa0-byte IndexMap bucket):
/// name at +0x40, description at +0x58.
#[repr(C)]
#[derive(Default)]
pub struct Outcome {
    pub head: [u128; 4],
    pub name: String,
    pub description: String,
    pub tail: [u64; 4],
}

/// Question: fallback outcome id at +0x30, named outcome ids at +0x38.
#[repr(C)]
#[derive(Default)]
pub struct Question {
    pub head: [u64; 6],
    pub fallback: u64,
    pub outcomes: BTreeSet<u64>,
}

/// The new outcome: name at +0, description at +0x18.
#[repr(C)]
pub struct OutcomeSpec {
    pub name: String,
    pub description: String,
}

/// State: outcome map at +0x90 (SipHash keys at +0xc8 and +0xd0).
#[repr(C)]
pub struct State {
    pub head: [u64; 18],
    pub outcomes: IndexMap<u64, Outcome>,
}

impl Question {
    /// The fallback outcome first, then the named outcomes in id order.
    pub fn outcome_ids(&self) -> impl Iterator<Item = u64> + '_ {
        std::iter::once(self.fallback).chain(self.outcomes.iter().copied())
    }
}

impl State {
    pub fn outcome_opt(&self, id: u64) -> Option<&Outcome> {
        self.outcomes.get(&id)
    }

    /// Only used by the sweep.py variant result_helper.
    pub fn outcome(&self, id: u64) -> Result<&Outcome, ActionError> {
        self.outcomes.get(&id).ok_or(ActionError::Code(8))
    }

    /// 0x3c0a360
    #[inline(never)]
    pub fn check_duplicate(&self, q: &Question, new: &OutcomeSpec) -> Result<(), ActionError> {
        for id in q.outcome_ids() {
            let o = self.outcome_opt(id).ok_or(ActionError::Code(8))?;
            if (o.name.as_str(), o.description.as_str()) == (new.name.as_str(), new.description.as_str()) {
                return Err(ActionError::Static("duplicate outcome name and description"));
            }
        }
        Ok(())
    }
}

/// Other users of u64-keyed maps, so that the SipHash helper stays out of line as in node #115. Scaffolding, not claimed.
#[inline(never)]
fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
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

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(Outcome, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let a: fn(&State, &Question, &OutcomeSpec) -> Result<(), ActionError> = State::check_duplicate;
    black_box(a);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(name: &str, description: &str) -> Outcome {
        Outcome { name: name.into(), description: description.into(), ..Default::default() }
    }

    #[test]
    fn layout_matches_node() {
        assert_eq!(std::mem::size_of::<Outcome>(), 0x90);
        assert_eq!(std::mem::offset_of!(Outcome, name), 0x40);
        assert_eq!(std::mem::offset_of!(Outcome, description), 0x58);
        assert_eq!(std::mem::offset_of!(Question, fallback), 0x30);
        assert_eq!(std::mem::offset_of!(Question, outcomes), 0x38);
        assert_eq!(std::mem::offset_of!(OutcomeSpec, description), 0x18);
        assert_eq!(std::mem::offset_of!(State, outcomes), 0x90);
    }

    #[test]
    fn duplicate_missing_and_ok() {
        let mut st = State { head: [0; 18], outcomes: IndexMap::new() };
        st.outcomes.insert(1, outcome("yes", "first"));
        st.outcomes.insert(2, outcome("no", "second"));
        let q = Question { fallback: 1, outcomes: [2].into_iter().collect(), ..Default::default() };
        let spec = |n: &str, d: &str| OutcomeSpec { name: n.into(), description: d.into() };
        assert_eq!(st.check_duplicate(&q, &spec("no", "third")), Ok(()));
        assert_eq!(st.check_duplicate(&q, &spec("no", "second")),
                   Err(ActionError::Static("duplicate outcome name and description")));
        assert_eq!(st.check_duplicate(&q, &spec("yes", "first")),
                   Err(ActionError::Static("duplicate outcome name and description")));
        let q = Question { fallback: 1, outcomes: [3].into_iter().collect(), ..Default::default() };
        assert_eq!(st.check_duplicate(&q, &spec("a", "b")), Err(ActionError::Code(8)));
        assert_eq!(st.check_duplicate(&q, &spec("yes", "first")),
                   Err(ActionError::Static("duplicate outcome name and description")));
    }
}
