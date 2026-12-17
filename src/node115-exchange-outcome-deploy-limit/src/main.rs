#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub type Address = [u8; 20];

/// node115_base::l1_map::L1Map (same definition and get as src/node115-base/src/l1_map.rs).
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

/// Outcome deployer record (0x50 B, active flag byte at +0x4c per RE-010-node115-exchange-deployer).
#[repr(C)]
pub struct DeployerRecord {
    pub head: [u64; 7],
    /// +0x38: outcomes deployed today by this deployer.
    pub deployed_today: u64,
    pub tail: [u32; 4],
}

#[repr(u16)]
pub enum ActionError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Last = 0x1a1,
}

/// Fields read by the outcome deploy-limit check 0x3c0a180; padding stands in for unknown fields.
#[repr(C)]
pub struct OutcomeLimits {
    pub head: [u64; 40],
    /// +0x140
    pub deployers: L1Map<Address, DeployerRecord>,
    pub mid: [u64; 3],
    /// +0x178
    pub deployed_today: u64,
    pub gap: u64,
    /// +0x188
    pub max_per_day: u64,
    /// +0x190
    pub max_per_deployer_per_day: u64,
}

#[inline(never)]
pub fn check_deploy_limits(st: &OutcomeLimits, deployer: &Address, n: u64) -> Result<(), ActionError> {
    if st.max_per_day.saturating_sub(st.deployed_today) < n {
        return Err(ActionError::Static("too many outcomes deployed today"));
    }
    if *deployer == [0u8; 20] {
        return Ok(());
    }
    let used = st.deployers.get(deployer).map_or(0, |r| r.deployed_today);
    if st.max_per_deployer_per_day.saturating_sub(used) < n {
        return Err(ActionError::Static("too many outcomes deployed today for deployer"));
    }
    Ok(())
}

/// Build device: a second VecDeque::binary_search_by caller (through L1Map::get_mut) keeps the search out of line, as 0x4554ae0 is in node 115.
#[inline(never)]
pub fn record_deploy(st: &mut OutcomeLimits, deployer: &Address, n: u64) {
    if let Some(r) = st.deployers.get_mut(deployer) {
        r.deployed_today += n;
    }
}

fn main() {
    black_box(record_deploy as fn(&mut OutcomeLimits, &Address, u64));
    black_box(check_deploy_limits as fn(&OutcomeLimits, &Address, u64) -> _);
}
