// MIT. #115 dual ring and B-tree lookup and inferred state padding.
type Address = [u8; 20];
#[repr(C)]
pub struct Trigger {
    fields: [u64; 27],
}
#[repr(C)]
pub struct State {
    head: [u64; 4],
    pub by_id: L1Map<u64, Trigger>,
    tail: [u64; 3],
}

use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl L1Map<Address, State> {
    #[inline]
    pub fn get(&self, key: &Address) -> Option<&State> {
        match self {
            Self::Small(ring) => {
                let Ok(i) = search_owner(ring, key) else {
                    return None;
                };
                ring.get(i).map(|row| &row.1)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}
pub mod search_owner {
    use super::*;
    #[inline(never)]
    pub fn search_owner(ring: &VecDeque<(Address, State)>, key: &Address) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
}
use search_owner::search_owner;
impl L1Map<u64, Trigger> {
    #[inline]
    pub fn get(&self, key: &u64) -> Option<&Trigger> {
        match self {
            Self::Small(ring) => {
                let Ok(i) = search_trigger(ring, key) else {
                    return None;
                };
                ring.get(i).map(|row| &row.1)
            }
            Self::Large(tree) => tree.get(key),
        }
    }
}
pub mod search_trigger {
    use super::*;
    #[inline(never)]
    pub fn search_trigger(ring: &VecDeque<(u64, Trigger)>, key: &u64) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
}
use search_trigger::search_trigger;
