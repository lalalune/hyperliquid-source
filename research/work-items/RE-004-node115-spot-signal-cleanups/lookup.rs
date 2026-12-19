// Concrete version of the patched node115-base L1Map::entry_ref.
// The key and value give this map the compact 64-entry limit.
use super::{Accounts, Address, Trigger};

#[inline(never)]
pub(super) fn entry_ref<'a>(
    a: &'a mut Accounts<Trigger>,
    user: &Address,
) -> Entry<'a, Address, L1Map<u64, Trigger>> {
    a.demote_if_small(Accounts::<Trigger>::ENTRY_LIMIT / 2);

    let position = if let L1Map::Small(rows) = a {
        let position = search(rows, user);
        if position.is_err() && rows.len() >= Accounts::<Trigger>::ENTRY_LIMIT {
            *a = L1Map::Large(std::mem::take(rows).into_iter().collect());
        }
        Some(position)
    } else {
        None
    };

    match a {
        L1Map::Small(rows) => match position.expect("compact map was searched") {
            Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
            Err(idx) => Entry::Vacant(VacantEntry::Small {
                map: rows,
                idx,
                key: *user,
            }),
        },
        L1Map::Large(tree) => match tree.entry(*user) {
            btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
            btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
        },
    }
}
