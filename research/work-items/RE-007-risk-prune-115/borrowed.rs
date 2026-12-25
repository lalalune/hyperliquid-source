// Adapted from src/node115-base/src/l1_map.rs. Borrow the incoming user key.
use crate::Genesis;
pub(crate) fn user_balance(g: &mut L1Map<usize, Genesis>, t: usize) -> &mut Genesis {
    g.entry(t).or_default()
}

impl<V> L1Map<[u8; 20], V> {
    pub fn user_entry(&mut self, key: &[u8; 20]) -> Entry<'_, [u8; 20], V> {
        self.demote_if_small(Self::ENTRY_LIMIT / 2);

        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(key));
            if position.is_err() && rows.len() >= Self::ENTRY_LIMIT {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };

        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small {
                    map: rows,
                    idx,
                    key: *key,
                }),
            },
            Self::Large(tree) => match tree.entry(*key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }
}
