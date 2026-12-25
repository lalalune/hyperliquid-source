//! The mempool step that follows a commit, with the ordered map it works on.
use crate::entry::{Entry, OccupiedEntry, VacantEntry};
use admission::{Address, Batch, Hash, Policy, Reason};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::ptr::drop_in_place;

/// Ordered map: a sorted ring while it is small, a tree above 64 rows.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Iter<'a, K, V>(Rows<'a, K, V>);

pub enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    // No inline attribute: ThinLTO imports this body first, and the tree iterator that it calls is then above the import limit.
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Rows::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Rows::Large(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Rows::Small(rows) => rows.size_hint(),
            Rows::Large(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter(match self {
            Self::Small(rows) => Rows::Small(rows.iter()),
            Self::Large(rows) => Rows::Large(rows.iter()),
        })
    }

    #[inline]
    fn demote_if_small(&mut self) {
        if let Self::Large(tree) = self
            && tree.len() < 32
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| rows.get(idx).map(|(_, v)| v)),
            Self::Large(tree) => tree.get(key),
        }
    }

    /// 0x2dcc970
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let idx = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(idx).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small();
        removed
    }

    /// 0x2db2090
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small();
        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= 64 {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };
        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct UserNonce {
    pub user: Address,
    pub nonce: u64,
}

/// Transactions of committed blocks.
#[repr(C)]
pub struct Committed {
    order: VecDeque<Hash>,
    nonces: L1Map<UserNonce, Hash>,
}

#[repr(C)]
pub struct Timed {
    pub arrival: [u64; 2],
    batch: Batch,
}

#[repr(C)]
pub struct Block {
    hashes: Vec<Hash>,
    rest: [u64; 44],
}

#[repr(C)]
pub struct Mempool {
    head: [u64; 10],
    committed: Committed,
    p1: [u64; (0x1c8 - 0x90) / 8],
    local: L1Map<Hash, Timed>,
    fallback: L1Map<Hash, Batch>,
    blocks: L1Map<Hash, Block>,
    p2: [u64; 4],
    policy: Policy,
}
const _: () = {
    assert!(std::mem::offset_of!(Mempool, committed) == 0x50);
    assert!(std::mem::offset_of!(Mempool, local) == 0x1c8);
    assert!(std::mem::offset_of!(Mempool, fallback) == 0x1e8);
    assert!(std::mem::offset_of!(Mempool, blocks) == 0x208);
    assert!(std::mem::offset_of!(Mempool, policy) == 0x248);
};

impl Committed {
    fn check(&self, policy: &Policy, hash: &Hash, batch: &Batch) -> Result<(), Reason> {
        let signed = &batch.signed;
        if let Some(other) = self.nonces.get(&UserNonce { user: signed.user, nonce: signed.nonce }) {
            return Err(Reason::UsedNonce(hash.clone(), other.clone()));
        }
        policy.check(hash, signed)
    }
}

impl Mempool {
    /// 0x2e1f9b0: moves the transactions that a proposer may no longer include to the fallback map.
    #[inline(never)]
    fn reclassify(&mut self) {
        let rejected: Vec<(Hash, Reason)> = self
            .local
            .iter()
            .filter_map(|(hash, timed)| {
                self.committed.check(&self.policy, hash, &timed.batch).err().map(|reason| (hash.clone(), reason))
            })
            .collect();
        let count = rejected.len();
        debug_assert!(count < 1 << 60);
        for (hash, _) in rejected {
            if let Some(Timed { batch, .. }) = self.local.remove(&hash) {
                self.fallback.entry(hash).or_insert(batch);
            }
        }
        self.retain_carried();
    }

    /// 0x2e210f0, a stand-in.
    #[inline(never)]
    fn retain_carried(&mut self) {
        let carried: BTreeSet<Hash> = black_box(BTreeSet::new());
        assert!(black_box(carried.len()) != 1);
        black_box(self);
    }

    /// Stands for the other readers of the map.
    #[inline(never)]
    pub fn oldest(&self) -> u64 {
        let mut oldest = u64::MAX;
        for (hash, timed) in self.local.iter() {
            if black_box(hash).0[0] == 0 {
                oldest = oldest.min(timed.arrival[0]);
            }
        }
        oldest
    }

    /// Stands for the size report (0x2346b80), which has an iterator of its own over ring or tree.
    #[inline(never)]
    pub fn arrivals(&self) -> Vec<(&Hash, &[u64; 2])> {
        match &self.local {
            L1Map::Small(rows) => rows.iter().map(|(hash, timed)| (hash, &timed.arrival)).collect(),
            L1Map::Large(rows) => rows.iter().map(|(hash, timed)| (hash, &timed.arrival)).collect(),
        }
    }

    /// Stands for the callers.
    pub fn commit(&mut self, hash: &Hash, batch: Batch) {
        drop(self.local.remove(hash));
        self.fallback.entry(hash.clone()).or_insert(batch);
        self.reclassify();
        self.retain_carried();
        self.reclassify();
        black_box(self.oldest());
        black_box(self.arrivals());
    }
}

/// Other users of the maps and of the drop glue.
pub fn keep() {
    black_box(drop_in_place::<Batch> as unsafe fn(_));
    black_box(drop_in_place::<Reason> as unsafe fn(_));
    black_box(drop_in_place::<(Hash, Reason)> as unsafe fn(_));
    black_box(drop_in_place::<Vec<(Hash, Reason)>> as unsafe fn(_));
}
