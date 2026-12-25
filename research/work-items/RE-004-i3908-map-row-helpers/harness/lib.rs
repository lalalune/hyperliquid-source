//! Two small functions of node #115 `assets` over the node's two-form ordered map:
//! 0x2b92a50 and 0x3703f00. Names are inferred. MIT.
//!
//! The modules matter: each is its own codegen unit, and what crosses them is inlined only at link time.

pub mod l1map {
    use std::collections::{BTreeMap, VecDeque};

    /// Sorted ring for few entries, B-tree for many. The declaration order sets the order of the drop tests.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub(crate) fn get(&self, key: &K) -> Option<&V> {
            match self {
                L1Map::Small(ring) => crate::ring::search(ring, key).ok().and_then(|i| ring.get(i)).map(|row| &row.1),
                L1Map::Large(tree) => tree.get(key),
            }
        }
    }
}

pub mod ring {
    use std::collections::VecDeque;

    /// Stand-in for the ring searches 0x24cb0a0 and 0x4556410.
    #[inline(never)]
    pub(crate) fn search<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        ring.binary_search_by(|(k, _)| k.cmp(key))
    }
}

/// The base lookup lies one call deeper than the local one, so its tree search stays a call.
pub mod base_get {
    use crate::l1map::L1Map;

    impl<K: Ord, V> L1Map<K, V> {
        pub(crate) fn get_base(&self, key: &K) -> Option<&V> {
            match self {
                L1Map::Small(ring) => crate::ring::search(ring, key).ok().and_then(|i| ring.get(i)).map(|row| &row.1),
                L1Map::Large(tree) => tree.get(key),
            }
        }
    }
}

pub mod base {
    use crate::l1map::L1Map;
    use crate::overlay::{Error, Row};

    pub(crate) fn row(base: &L1Map<u64, Row>, id: u64) -> Result<&Row, Error> {
        base.get_base(&id).ok_or(Error::Missing)
    }
}

pub mod overlay {
    use crate::l1map::L1Map;

    /// The key type of the local map differs from that of the base: their ring searches are separate copies.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct LocalId(pub u64);

    #[derive(Debug, PartialEq, Eq)]
    pub struct Row(pub [u64; 22]);

    /// Changed rows on top of an unchanged base map.
    pub struct Overlay<'a> {
        pub local: L1Map<LocalId, Row>,
        pub base: &'a L1Map<u64, Row>,
    }

    /// Only the value 9 is observed.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Error {
        Missing = 9,
    }

    /// 0x2b92a50: the local row if there is one, else the base row, else error 9.
    #[inline(never)]
    pub fn overlay_row<'a>(rows: &'a Overlay<'a>, id: u64) -> Result<&'a Row, Error> {
        match rows.local.get(&LocalId(id)) {
            Some(row) => Ok(row),
            None => crate::base::row(rows.base, id),
        }
    }
}

pub mod pair {
    use crate::l1map::L1Map;

    pub type First = L1Map<u64, [u64; 2]>;
    pub type Second = L1Map<u64, [u64; 3]>;

    pub(crate) fn second(pair: (First, Option<Second>)) -> Option<Second> {
        pair.1
    }
}

pub mod pair_or {
    use crate::pair::{First, Second};

    /// 0x3703f00: the second part of a found pair, else the default. What is not returned is dropped.
    #[inline(never)]
    fn second_or(found: Option<(First, Option<Second>)>, default: Option<Second>) -> Option<Second> {
        found.map_or(default, crate::pair::second)
    }

    /// The node calls 0x3703f00 directly from 0x36961e0; this caller is a stand-in.
    #[inline(never)]
    pub fn call_second_or(found: Option<(First, Option<Second>)>, default: Option<Second>, out: &mut Option<Second>) {
        *out = second_or(found, default);
    }
}

/// Other users of the same maps, which keep the shared functions out of line as in the node.
pub mod others {
    use crate::{l1map::L1Map, overlay::{LocalId, Row}};
    use std::collections::{BTreeMap, VecDeque};
    use std::hint::black_box;

    #[inline(never)]
    pub fn contains(tree: &BTreeMap<u64, Row>, base: &L1Map<u64, Row>, id: &u64) -> (bool, bool) {
        (tree.contains_key(id), base.get(id).is_some())
    }
    #[inline(never)]
    pub fn local_index(ring: &VecDeque<(LocalId, Row)>, id: &LocalId) -> Option<usize> {
        crate::ring::search(ring, id).ok()
    }
    #[inline(never)]
    pub fn drop_two(a: BTreeMap<u64, [u64; 2]>, b: BTreeMap<u64, [u64; 2]>) {
        drop(a);
        black_box(());
        drop(b);
    }
    #[inline(never)]
    pub fn count(tree: BTreeMap<u64, [u64; 3]>) -> usize {
        tree.into_iter().count()
    }
    #[inline(never)]
    pub fn walk(tree: BTreeMap<u64, [u64; 3]>) {
        for row in tree {
            black_box(row);
        }
    }
}
