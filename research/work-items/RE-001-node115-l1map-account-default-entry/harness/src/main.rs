//! RE-001 #3906. `or_insert_with` with a copied account. MIT.
mod account;
mod entry;
#[cfg(not(test))]
mod jem;
mod users;

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: jem::Jemalloc = jem::Jemalloc;

fn main() {
    std::hint::black_box((users::by_address as *const (), users::by_request as *const (), users::plain as *const ()));
}

#[cfg(test)]
mod tests {
    use crate::account::{Account, Address, Context, Users};
    use crate::entry::{Entry, OccupiedEntry, VacantEntry};
    use crate::users::{by_address, by_request, plain, Request};
    use std::collections::{btree_map, BTreeMap, VecDeque};

    fn account(balance: i64) -> Account {
        Account { balance, ..Account::default() }
    }
    fn context() -> Context {
        Context { head: [0; 12], users: Users(vec![([1; 20], account(10)), ([2; 20], account(20))]) }
    }
    fn small(rows: &mut VecDeque<(Address, Account)>, key: Address) -> Entry<'_, Address, Account> {
        match rows.binary_search_by(|row| row.0.cmp(&key)) {
            Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
            Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
        }
    }
    fn large(tree: &mut BTreeMap<Address, Account>, key: Address) -> Entry<'_, Address, Account> {
        match tree.entry(key) {
            btree_map::Entry::Occupied(e) => Entry::Occupied(OccupiedEntry::Large(e)),
            btree_map::Entry::Vacant(e) => Entry::Vacant(VacantEntry::Large(e)),
        }
    }

    #[test]
    fn a_miss_copies_the_users_account_or_the_empty_one() {
        let context = context();
        let (mut rows, mut tree) = (VecDeque::new(), BTreeMap::new());
        for (user, balance) in [([2; 20], 20), ([3; 20], 0), ([1; 20], 10)] {
            assert_eq!(by_address(small(&mut rows, user), &context, &user).balance, balance);
            let request = Request { head: [0; 7], user };
            assert_eq!(by_request(large(&mut tree, user), &context, &request).balance, balance);
        }
        assert_eq!(rows.iter().map(|r| r.0[0]).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(tree.len(), 3);
    }

    #[test]
    fn a_hit_keeps_the_stored_account() {
        let context = context();
        let (mut rows, mut tree) = (VecDeque::new(), BTreeMap::new());
        plain(small(&mut rows, [1; 20]), account(5)).balance += 1;
        plain(large(&mut tree, [1; 20]), account(7)).balance += 1;
        assert_eq!(by_address(small(&mut rows, [1; 20]), &context, &[1; 20]).balance, 6);
        assert_eq!(by_address(large(&mut tree, [1; 20]), &context, &[1; 20]).balance, 8);
        assert_eq!(context.users.0[0].1.balance, 10);
    }

    #[test]
    fn layout() {
        assert_eq!(size_of::<Account>(), 120);
        assert_eq!(std::mem::offset_of!(Context, users), 0x60);
        assert_eq!(std::mem::offset_of!(Request, user), 0x38);
    }
}
