//! Sorts of order rows by whether the order can close a position, then by notional. Names are inferred.
use state::{Address, State};

#[derive(Clone, Copy, PartialEq)]
pub enum Side {
    Buy,
    Sell,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Order {
    pub price: u64,
    pub asset: u64,
    pub size: u64,
    pub word: u64,
    pub side: Side,
}

const MAX_NOTIONAL: u64 = i64::MAX as u64 - 1;

/// Price times size, if it stays below the largest signed value.
#[inline]
pub fn notional(price: u64, size: u64) -> Option<u64> {
    let (product, overflow) = price.overflowing_mul(size);
    if overflow || product > MAX_NOTIONAL {
        None
    } else {
        Some(product)
    }
}

/// Whether the order is on the other side of the position and no larger.
#[inline]
pub fn closes(state: &State, user: &Address, asset: u64, size: u64, side: Side) -> bool {
    let position = state.size(*user, asset);
    size <= position.unsigned_abs() && (position > 0) != (side == Side::Buy)
}

/// Orders that do not close come first, each group by rising notional.
#[inline(never)]
pub fn closing_last(orders: &mut [Order], state: &State, user: &Address) {
    orders.sort_by_key(|&Order { asset, price, side, size, .. }| {
        (closes(state, user, asset, size, side), notional(price, size))
    });
}

/// The same order at a second place. #115 has two copies of the sort.
#[inline(never)]
pub fn closing_last_again(orders: &mut [Order], state: &State, user: &Address) {
    orders.sort_by_key(|&Order { asset, price, side, size, .. }| {
        (closes(state, user, asset, size, side), notional(price, size))
    });
}

#[inline(never)]
pub fn mixed_a(orders: &mut [Order]) {
    orders.sort_by_key(|o| (o.price ^ 3, o.asset))
}

#[inline(never)]
pub fn mixed_b(orders: &mut [Order]) {
    orders.sort_by_key(|o| (o.price ^ 4, o.asset))
}

#[inline(never)]
pub fn mixed_c(orders: &mut [Order]) {
    orders.sort_by_key(|o| (o.price ^ 5, o.asset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use state::{Account, Position, SmallMap};
    use std::collections::{BTreeMap, VecDeque};

    const USER: Address = state::Bytes([7; 20]);

    fn states() -> [State; 2] {
        let row = |size| Position { words: [0; 2], size, more: [0; 5] };
        let held = [(1, row(5)), (2, row(-5))];
        [SmallMap::Flat(VecDeque::from(held)), SmallMap::Tree(BTreeMap::from(held))].map(|positions| {
            let account = Account { positions, rest: [0; 11] };
            State { head: [0; 12], users: [(USER, account)].into_iter().collect() }
        })
    }

    fn sorted(state: &State, rows: &[(u64, u64, u64, Side)]) -> Vec<u64> {
        let mut orders: Vec<Order> = (0..)
            .zip(rows)
            .map(|(word, &(asset, price, size, side))| Order { price, asset, size, word, side })
            .collect();
        closing_last(&mut orders, state, &USER);
        orders.iter().map(|o| o.word).collect()
    }

    #[test]
    fn puts_closing_orders_last_and_then_sorts_by_notional() {
        let rows = [
            (1, 1, 5, Side::Sell), // closes the long
            (1, 9, 6, Side::Sell), // larger than the position
            (1, 3, 5, Side::Buy),  // adds
            (2, 1, 4, Side::Buy),  // closes the short
            (2, 1, 1, Side::Sell), // adds
            (3, 2, 1, Side::Buy),  // no position
        ];
        for state in states() {
            assert_eq!(sorted(&state, &rows), [4, 5, 2, 1, 3, 0]);
        }
    }

    #[test]
    fn a_notional_out_of_range_comes_first() {
        let rows = [(3, 1, 1, Side::Buy), (3, u64::MAX, 2, Side::Buy), (3, i64::MAX as u64, 1, Side::Buy)];
        assert_eq!(sorted(&states()[0], &rows), [1, 2, 0]);
        assert_eq!(notional(MAX_NOTIONAL, 1), Some(MAX_NOTIONAL));
    }
}
