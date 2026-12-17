use chrono::{NaiveDateTime, TimeDelta};
use indexmap::IndexMap;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

pub type Address = [u8; 20];

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StakeState {
    Inactive = 0,
    Active = 1,
    Other = 2,
}

#[repr(C)]
pub struct StakeInfo {
    pub words: [u64; 9],
    pub pad4: u32,
    pub state: StakeState,
    pub tail: [u8; 3],
}

#[repr(C)]
pub struct OutcomeItem {
    pub head: [u8; 0x60],
    pub deployer: Option<Address>,
    pub tail: [u8; 0x13],
}

#[repr(C)]
pub struct OutcomeTracker {
    pub pad: [u8; 0x90],
    pub outcomes: IndexMap<u64, OutcomeItem>,
}

pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            SmallMap::Small(v) => {
                let idx = v.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                v.get_mut(idx).map(|(_, val)| val)
            }
            SmallMap::Large(m) => m.get_mut(key),
        }
    }
}

impl OutcomeTracker {
    #[inline]
    pub fn has_active_outcomes(&self, deployer: Address) -> bool {
        self.outcomes
            .par_values()
            .filter(|o| o.deployer == Some(deployer))
            .count()
            > 0
    }
}
