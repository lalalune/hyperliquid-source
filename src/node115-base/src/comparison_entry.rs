//! Lazy comparison cache for the L1Map entry at node #115 0x3f17df0.
//! Resolution and comparison belong to the caller. The map only stores
//! their result, keeping the base crate independent of the table type.

use crate::l1_map::Entry;

pub trait TableStore<'s> {
    type Table;
    type Relation;
    fn resolve(&'s self, id: u32) -> Self::Table;
    fn compare(left: &Self::Table, right: &Self::Table) -> Self::Relation;
}

/// Compare the supplied table on the left with the resolved table on the right.
/// Occupied entries skip both operations.
#[inline]
pub fn get_or_compare<'a, 's, S: TableStore<'s>>(
    entry: Entry<'a, u32, S::Relation>,
    store: &'s S,
    id: u32,
    left: &S::Table,
) -> &'a mut S::Relation {
    entry.or_insert_with(|| {
        let right = store.resolve(id);
        S::compare(left, &right)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_map::L1Map;
    use std::cmp::Ordering;

    struct Store([u32; 2]);

    impl<'s> TableStore<'s> for Store {
        type Table = u32;
        type Relation = Ordering;

        fn resolve(&'s self, id: u32) -> u32 {
            self.0[id as usize]
        }

        fn compare(left: &u32, right: &u32) -> Ordering {
            left.cmp(right)
        }
    }

    #[test]
    fn compares_in_order_once_per_key_across_promotion() {
        let mut map = L1Map::new();
        let store = Store([7, 9]);
        for id in 0..96 {
            let value = get_or_compare(map.entry(id), &store, id % 2, &8);
            assert_eq!(
                *value,
                if id % 2 == 0 {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            );
            *value = Ordering::Equal;
        }
        assert!(map.is_large());
        for id in 0..96 {
            let hit = get_or_compare(map.entry(id), &store, u32::MAX, &8);
            assert_eq!(*hit, Ordering::Equal);
        }
    }
}
