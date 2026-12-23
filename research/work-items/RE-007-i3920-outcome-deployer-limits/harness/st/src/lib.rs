#![forbid(unsafe_code)]
//! Outcome deployment state stand-in for node #115 0x2f175e0 (issue 3920). MIT.
//!
//! Layout follows the fields the node body reads; padding stands in for unknown fields. The L1Map definition and get
//! are those of src/node115-base/src/l1_map.rs (as in RE-010-node115-exchange-outcome-deploy-limit).
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get_mut(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get_mut(key),
        }
    }
}

/// Per-deployer record (0x50 B); +0x38 is the count of outcomes deployed today.
#[repr(C)]
pub struct DeployerRecord {
    pub head: [u64; 7],
    pub deployed_today: u64,
    pub tail: [u32; 4],
}

/// 160-byte outcome row; the node compares Option<Address> at +0x78 with Some(deployer).
#[repr(C)]
pub struct Outcome {
    pub head: [u64; 15],
    pub deployer: Option<Address>,
    pub tail: [u8; 19],
}

/// Fields read by 0x2f175e0 (and by the exchange deploy-limit check 0x3c0a180 at +0x140, +0x178, +0x188, +0x190).
#[repr(C)]
pub struct OutcomeDeployState {
    pub head: [u64; 18],
    /// +0x90 (pointer +0x98, length +0xa0)
    pub outcomes: Vec<Outcome>,
    pub mid: [u64; 19],
    /// +0x140
    pub deployers: L1Map<Address, DeployerRecord>,
    pub gap: [u64; 3],
    /// +0x178
    pub deployed_today: u64,
    pub gap2: u64,
    /// +0x188
    pub max_per_day: u64,
    /// +0x190
    pub max_per_deployer_per_day: u64,
    pub gap3: u64,
    /// +0x1a0
    pub max_active_per_deployer: u64,
}

impl OutcomeDeployState {
    /// Outcomes deployed today by this deployer (0 when unknown). Takes the address by value: the caller's copy is
    /// what the node passes to the search (it copies the 20 bytes to its frame on entry).
    pub fn deployed_today_by(&self, deployer: Address) -> u64 {
        self.deployers.get(&deployer).map_or(0, |r| r.deployed_today)
    }

    /// Outcomes whose deployer is this address, counted with rayon (bridge callback node 0x3ddbac0, helper 0x3ebdf70).
    pub fn active_for(&self, deployer: &Address) -> usize {
        self.outcomes.par_iter().map(|o| &o.deployer).filter(|d| **d == Some(*deployer)).count()
    }
}

/// Build device: another user of active_for, so the rayon callback instance is shared and stays out of line.
#[inline(never)]
pub fn too_many_active(st: &OutcomeDeployState, deployer: &Address, n: u64) -> bool {
    st.max_active_per_deployer < st.active_for(deployer) as u64 + n
}

/// Build device: a third user of active_for.
#[inline(never)]
pub fn has_active(st: &OutcomeDeployState, deployer: &Address) -> bool {
    st.active_for(deployer) > 0
}

/// Build device: an L1Map::get_mut caller, so VecDeque::binary_search_by has a second user and stays out of line.
#[inline(never)]
pub fn record_deploy(st: &mut OutcomeDeployState, deployer: &Address, n: u64) {
    if let Some(r) = st.deployers.get_mut(deployer) {
        r.deployed_today += n;
    }
}
