use indexmap::IndexMap;
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct User(pub [u8; 20]);
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
pub type Book = IndexMap<User, Account>;
#[repr(C)]
pub struct Account {
    rows: IndexMap<usize, Row>,
    aggregate: u64,
}
#[repr(C)]
// A leading niche models the bucket layout. No nonzero invariant is established for native data.
pub struct Row {
    multiplier: std::num::NonZeroU64,
    sides: [u64; 2],
    budgets: [u64; 2],
    quantity: i64,
    divisor: u32,
}
#[repr(u8)]
#[derive(Copy, Clone)]
pub enum Side {
    Bid,
    Ask,
}
#[no_mangle]
pub fn resting(book: &Book, user: User, asset: usize, side: Side) -> (u64, u64) {
    if let Some(row) = book.get(&user).and_then(|a| a.rows.get(&asset)) {
        (row.sides[side as usize], row.budgets[side as usize])
    } else {
        (0, 0)
    }
}
// Additional consumers expose the separately callable indexmap helpers.
pub fn account<'a>(book: &'a Book, user: &User) -> Option<&'a Account> {
    book.get(user)
}
pub fn insert(a: &mut Account, asset: usize, row: Row) -> Option<Row> {
    a.rows.insert(asset, row)
}
pub fn deterministic(
    a: &IndexMap<usize, Row, std::hash::BuildHasherDefault<std::hash::DefaultHasher>>,
    asset: usize,
) -> Option<usize> {
    a.get_index_of(&asset)
}
pub fn open(book: &mut Book, user: User, account: Account) -> Option<Account> {
    book.insert(user, account)
}
pub fn remove(b: &mut Book, u: &User) -> Option<Account> {
    b.swap_remove(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    const USER: User = User([0x33; 20]);
    fn empty() -> Account {
        Account {
            rows: IndexMap::new(),
            aggregate: 42,
        }
    }
    fn row(x: u64) -> Row {
        Row {
            multiplier: 1.try_into().unwrap(),
            sides: [x, u64::MAX],
            budgets: [0, x + 1],
            quantity: -1,
            divisor: 2,
        }
    }
    #[test]
    fn misses_and_singleton() {
        let mut b = Book::new();
        assert_eq!(resting(&b, USER, 0, Side::Ask), (0, 0));
        open(&mut b, USER, empty());
        assert_eq!(resting(&b, USER, 0, Side::Bid), (0, 0));
        insert(b.get_mut(&USER).unwrap(), 0, row(7));
        let mut other = USER;
        other.0[19] ^= 1;
        assert_eq!(resting(&b, other, 0, Side::Bid), (0, 0));
        assert_eq!(resting(&b, USER, 1 << 32, Side::Ask), (0, 0));
        assert_eq!(resting(&b, USER, 0, Side::Bid), (7, 0));
        assert_eq!(resting(&b, USER, 0, Side::Ask), (u64::MAX, 8));
    }
    #[test]
    fn indexed_full_width() {
        let mut b = Book::new();
        for user in [USER, User([1; 20])] {
            let mut a = empty();
            insert(&mut a, 3, row(42));
            insert(&mut a, 3 + (1 << 32), row(user.0[0] as u64));
            open(&mut b, user, a);
        }
        assert_eq!(resting(&b, USER, 3 + (1 << 32), Side::Bid), (0x33, 0));
        assert_eq!(resting(&b, USER, 3, Side::Ask), (u64::MAX, 43));
        assert_eq!(resting(&b, USER, usize::MAX, Side::Bid), (0, 0));
        assert_eq!(resting(&b, User([2; 20]), 3, Side::Ask), (0, 0));
    }
}
