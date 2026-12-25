//! Ordered map of the state, as in the node's `base/src/l1_map`: a ring of sorted rows that becomes a tree when it grows.
//! `remove` follows `src/node115-base/src/l1_map.rs` of this repository (MIT).
use std::collections::{BTreeMap, VecDeque};
use std::sync::LazyLock;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    const ENTRY_LIMIT: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self {
            if tree.len() < minimum {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let removed = match self {
            Self::Small(rows) => {
                let index = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                rows.remove(index).map(|(_, value)| value)
            }
            Self::Large(tree) => tree.remove(key),
        };
        self.demote_if_small(Self::ENTRY_LIMIT / 2);
        removed
    }
}

static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect::<Vec<_>>().join(" "));

/// A text that is computed from the program arguments on first use. The close-out evaluates it and drops the result.
pub fn cached_arguments() -> &'static str { &ARGUMENTS }
