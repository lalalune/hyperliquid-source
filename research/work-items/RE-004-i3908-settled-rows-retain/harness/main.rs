#![forbid(unsafe_code)]
//! Node #115 `0x2317810` and `0x5b2c080`: move the amounts of settled rows into totals per user. MIT.
use l1_map::{Entry, L1Map};
use std::hint::black_box;
use std::ops::{Add, AddAssign};
use std::panic::Location;

mod l1_map;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Amount(u64);

impl Add for Amount {
    type Output = Self;
    /// Report an overflow and saturate.
    #[inline]
    fn add(self, other: Self) -> Self {
        match self.0.checked_add(other.0) {
            Some(sum) => Self(sum),
            None => {
                base::alert(0, Location::caller());
                Self(self.0.saturating_add(other.0))
            }
        }
    }
}

impl AddAssign for Amount {
    #[inline]
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}

pub type User = [u8; 20];

/// Row of 0x48 bytes. The meaning of the first four words is unknown.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
pub struct Row {
    head: [u64; 4],
    left: u64,
    amount: Amount,
    user: User,
}

/// Node `0x2317810..0x2317b04` and `0x5b2c080..0x5b2c374`.
#[inline(never)]
pub fn settle(rows: &mut Vec<Row>, totals: &mut L1Map<User, Amount>) {
    rows.retain(|row| {
        let Row { left, amount, user, .. } = *row;
        if left != 0 {
            return true;
        }
        *totals.entry(user).or_default() += amount;
        base::touch();
        false
    });
}

fn main() {
    black_box(settle as fn(&mut Vec<Row>, &mut L1Map<User, Amount>));
    // Taking the address keeps the pointer arguments of the boundary.
    black_box(L1Map::entry as for<'a> fn(&'a mut L1Map<User, Amount>, User) -> Entry<'a, User, Amount>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    fn row(tag: u64, left: u64, amount: u64, user: u8) -> Row {
        Row { head: [tag; 4], left, amount: Amount(amount), user: [user; 20] }
    }
    fn list(map: L1Map<User, Amount>) -> Vec<(u8, u64)> {
        match map {
            L1Map::Small(rows) => rows.into_iter().map(|(user, amount)| (user[0], amount.0)).collect(),
            L1Map::Large(tree) => tree.into_iter().map(|(user, amount)| (user[0], amount.0)).collect(),
        }
    }

    #[test]
    fn layout() {
        assert_eq!((size_of::<Row>(), size_of::<Entry<'_, User, Amount>>()), (0x48, 0x40));
        assert_eq!((offset_of!(Row, left), offset_of!(Row, amount), offset_of!(Row, user)), (0x20, 0x28, 0x30));
    }
    #[test]
    fn settled_rows_move_to_the_totals() {
        for mut totals in [L1Map::Small(VecDeque::new()), L1Map::Large(BTreeMap::new())] {
            let mut rows = vec![row(0, 1, 5, 9), row(1, 0, 7, 9), row(2, 0, 11, 3), row(3, 2, 13, 3), row(4, 0, 17, 9)];
            settle(&mut rows, &mut totals);
            assert_eq!(rows, [row(0, 1, 5, 9), row(3, 2, 13, 3)]);
            assert_eq!(list(totals), [(3, 11), (9, 24)]);
        }
    }
    #[test]
    fn open_rows_stay() {
        let mut totals = L1Map::Small(VecDeque::new());
        let mut rows = vec![row(0, 1, 5, 9), row(1, u64::MAX, 7, 8)];
        settle(&mut rows, &mut totals);
        assert_eq!((rows.len(), list(totals)), (2, vec![]));
        settle(&mut Vec::new(), &mut L1Map::Small(VecDeque::new()));
    }
    #[test]
    fn totals_saturate() {
        let mut totals = L1Map::Small(VecDeque::new());
        settle(&mut vec![row(0, 0, u64::MAX, 1), row(0, 0, 2, 1), row(0, 0, 3, 2)], &mut totals);
        assert_eq!(list(totals), [(1, u64::MAX), (2, 3)]);
    }
}
