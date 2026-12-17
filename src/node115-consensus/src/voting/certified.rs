//! Certified-block lookup and equivocation at #115 VA 0x2e1fe30.
use super::CertifiedHash;
use std::collections::{BTreeMap, VecDeque};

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
