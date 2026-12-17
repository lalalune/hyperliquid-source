mod account;
mod map;
mod meta;
mod rest;

use limits::User;
use rest::{Index, Order, Px, State, Status, Users};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(rest::rest as fn(&mut State, u64, &Order) -> Status);
    black_box(rest::release as fn(&mut State, u64, &User, bool, Px, u64));
    black_box(meta::default_leverage as fn(u64, &meta::Meta) -> meta::Leverage);
    black_box(Users::get as for<'a> fn(&'a Users, &limits::User) -> Option<&'a account::Account>);
    black_box(Index::apply as fn(&mut Index, &rest::Row));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rest::{OracleRow, Row};
    use std::mem::offset_of;

    /// The stand-in bounds are 1 and 2.
    fn status(size: u64, limit: u64, mark: u64, reduce_only: bool) -> &'static str {
        let row = OracleRow {
            prefix: [0; 4],
            mark: Px::new(mark).unwrap(),
            suffix: [0; 7],
        };
        let mut state = State {
            meta: meta::Meta { words: [0; 12] },
            users: Users {
                rows: vec![],
                rest: [0; 6],
            },
            index: Index { words: [0; 20] },
            oracle: vec![row],
        };
        let limit = Px::new(limit).unwrap();
        let order = Order {
            user: [7; 20],
            side: true,
            limit,
            size,
            requested: size,
            reduce_only,
        };
        match rest::rest(&mut state, 30_000, &order) {
            Status::Resting => "resting",
            Status::OverLimit => "over limit",
            Status::OverMargin => "over margin",
            _ => unreachable!(),
        }
    }

    #[test]
    fn bounds() {
        assert_eq!(status(1, 5, 5, false), "resting");
        assert_eq!(status(2, 5, 5, false), "over limit");
        assert_eq!(status(3, 5, 5, false), "over margin");
        assert_eq!(status(4, 5, 20, false), "resting");
        // Reducing compares sizes and ignores prices.
        assert_eq!(status(1, 9, 1, true), "resting");
        assert_eq!(status(1, 9, 1, false), "over margin");
        assert_eq!(status(2, 9, 1, true), "over limit");
    }

    #[test]
    fn products_stay_below_the_signed_maximum() {
        let max = i64::MAX as u64;
        assert_eq!(status(1, max - 1, max - 1, false), "resting");
        assert_eq!(status(1, 1, max, false), "over margin");
        assert_eq!(status(u64::MAX, 2, 1, false), "over margin");
    }

    #[test]
    fn releases_without_a_position() {
        let mut state = State {
            meta: meta::Meta { words: [0; 12] },
            users: Users {
                rows: vec![],
                rest: [0; 6],
            },
            index: Index { words: [0; 20] },
            oracle: vec![],
        };
        let price = Px::new(5).unwrap();
        let row = OracleRow {
            prefix: [0; 4],
            mark: price,
            suffix: [0; 7],
        };
        state.oracle.push(row);
        rest::release(&mut state, 30_000, &[7; 20], true, price, 1);
    }

    #[test]
    fn layouts() {
        let order = [
            offset_of!(Order, size),
            offset_of!(Order, requested),
            offset_of!(Order, limit),
            offset_of!(Order, user),
            offset_of!(Order, side),
            offset_of!(Order, reduce_only),
        ];
        assert_eq!(order, [0, 8, 0x10, 0x18, 0x2c, 0x2d]);
        let row = [
            offset_of!(Row, asset),
            offset_of!(Row, requested),
            offset_of!(Row, size),
            offset_of!(Row, limit),
            offset_of!(Row, mark),
            offset_of!(Row, user),
            offset_of!(Row, leverage),
            offset_of!(Row, side),
            offset_of!(Row, add),
        ];
        assert_eq!(row, [0, 8, 0x10, 0x18, 0x20, 0x28, 0x3c, 0x40, 0x41]);
    }
}
