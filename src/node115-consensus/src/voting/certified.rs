//! Certified-block lookup and equivocation at #115 VA 0x2e1fe30, and the
//! FIFO upsert 0x2cacdb0 that bounds the certified map.
use super::CertifiedHash;
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};

/// Eviction limit of the certified-hash FIFO. The consensus constructor 0x2e1b6b0
/// stores it at 0x2e1c11d (`mov qword ptr [rsp+0xbc0], 0x186a0`); the FIFO then moves
/// to mempool+0xa0 and state+0x158, so the limit sits at state+0x198. The two other
/// FIFOs built in the same block (mempool+0x00, +0x50) get the same value.
pub const CERTIFIED_LIMIT: u64 = 100_000;

/// Key queue and limit of the FIFO at state+0x158 (`RE-008-node115-certified-fifo-emulation`).
/// The queue holds rounds oldest-inserted first. The map it bounds stays with the caller,
/// as `HotStuffVoteState::certified_blocks`; its ring/tree representation is not modeled.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fifo {
    pub order: VecDeque<u64>,
    pub limit: u64,
}

impl Default for Fifo {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            limit: CERTIFIED_LIMIT,
        }
    }
}

impl Fifo {
    /// Reconstructs 0x2cacdb0. A present key has its payload replaced in place and is not
    /// queued again; a missing key is inserted and appended. Both paths then pop the oldest
    /// queued key and remove it from the map while the queue is longer than the limit, so a
    /// limit of zero also removes the key just written.
    pub fn upsert(&mut self, map: &mut BTreeMap<u64, CertifiedHash>, key: u64, value: CertifiedHash) {
        match map.entry(key) {
            Entry::Occupied(mut slot) => {
                slot.insert(value);
            }
            Entry::Vacant(slot) => {
                slot.insert(value);
                self.order.push_back(key);
            }
        }
        while self.order.len() as u64 > self.limit {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            map.remove(&oldest);
        }
    }
}

/// Both representations associate at most one hash with an unsigned round.
/// Ring rows are sorted in logical order, including across a wrap.
pub enum Index {
    Ring(VecDeque<(u64, CertifiedHash)>),
    Tree(BTreeMap<u64, CertifiedHash>),
}

/// The FIFO owns insertion, eviction and promotion. The conflict sink
/// receives the incoming hash first, as in the mempool diagnostic.
pub trait Store {
    fn index(&self) -> &Index;

    /// The helper receives a pointer to the local key slot. It must leave
    /// the round unchanged. An out-of-bounds hit is treated as a miss.
    fn search(rows: &VecDeque<(u64, CertifiedHash)>, round: &mut u64) -> Result<usize, usize> {
        rows.binary_search_by_key(round, |row| row.0)
    }

    #[track_caller]
    fn insert(&mut self, round: u64, hash: CertifiedHash);
    #[track_caller]
    fn conflict(&mut self, round: &u64, incoming: &CertifiedHash, existing: &CertifiedHash);
}

/// Preserve the first certified hash, even when the new certificate conflicts.
#[inline(always)]
pub fn observe<S: Store>(store: &mut S, mut round: u64, hash: CertifiedHash) {
    let found = match store.index() {
        Index::Ring(rows) => S::search(rows, &mut round)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|(_, v)| v),
        Index::Tree(tree) => tree.get(&round),
    };
    if let Some(&existing) = found {
        if existing != hash {
            store.conflict(&round, &hash, &existing);
        }
    } else {
        store.insert(round, hash);
    }
}
