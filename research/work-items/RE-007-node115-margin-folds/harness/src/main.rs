use book::{Requirement, Store};
use margin::oracle::Oracle;
use margin::qty::Signed;
use margin::state::{Deficit, Totals, UserState};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
type R = Requirement;

fn main() {
    black_box(UserState::totals as fn(&UserState, bool, R, u8, &Oracle, &Store) -> Totals);
    black_box(
        UserState::available as fn(&UserState, Option<u64>, R, u8, &Oracle, &Store) -> Signed,
    );
    black_box(UserState::deficits as fn(&UserState, &User, R, u8, &Oracle, &Store) -> Vec<Deficit>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use book::{Leverage, Position, EVENTS};
    use margin::oracle::Row;
    use rows::{AssetMap, Positions};
    use std::collections::{BTreeMap, VecDeque};
    use std::num::NonZeroU32;

    const USER: User = [7; 20];
    const STORE: Store = Store(0);

    fn cross(size: i64) -> Position {
        position(Leverage::Cross(NonZeroU32::new(5).unwrap()), size)
    }

    fn isolated(size: i64, balance: i64) -> Position {
        position(
            Leverage::Isolated(NonZeroU32::new(2).unwrap(), balance),
            size,
        )
    }

    fn position(leverage: Leverage, size: i64) -> Position {
        Position {
            leverage,
            size,
            words: [0; 5],
        }
    }

    /// The mark of every asset is 10.
    fn oracle() -> Oracle {
        let row = || Row {
            prefix: [0; 4],
            mark: 10,
            suffix: [0; 7],
        };
        Oracle {
            rows: vec![row(), row(), row()],
        }
    }

    /// The account with its positions in a deque and in a tree.
    fn states(balance: i64, positions: &[(u64, Position)]) -> [UserState; 2] {
        let flat = AssetMap::Flat(VecDeque::from(positions.to_vec()));
        let tree = AssetMap::Tree(BTreeMap::from_iter(positions.iter().copied()));
        [flat, tree].map(|positions| UserState {
            positions: Positions(positions),
            words: [0; 5],
            balance: Signed(balance),
        })
    }

    #[test]
    fn totals_take_cross_positions_or_all() {
        // Cross: value 100, required 20. Isolated: value -50 + 60 = 10.
        for state in states(1000, &[(10_000, cross(10)), (10_001, isolated(-5, 60))]) {
            let sum = |all| {
                let t = state.totals(all, R::Initial, 0, &oracle(), &STORE);
                (t.value.0, t.required.0, t.notional.0, t.balance.0)
            };
            assert_eq!(sum(false), (1100, 20, 100, 1000));
            assert_eq!(sum(true), (1110, 30, 150, 1060));
        }
    }

    #[test]
    fn totals_saturate() {
        for state in states(i64::MAX, &[(0, cross(1))]) {
            EVENTS.set(0);
            let totals = state.totals(false, R::Initial, 0, &oracle(), &STORE);
            assert_eq!((totals.value.0, EVENTS.get()), (i64::MAX, 1));
        }
    }

    #[test]
    fn available_is_value_above_the_requirement() {
        for state in states(-200, &[(0, cross(10)), (1, isolated(-5, 60))]) {
            let get = |asset| state.available(asset, R::Initial, 0, &oracle(), &STORE).0;
            assert_eq!(get(None), -200 + 100 - 20);
            assert_eq!(get(Some(1)), 10 - 25);
            assert_eq!(get(Some(2)), 0);
        }
    }

    #[test]
    #[should_panic]
    fn available_of_one_asset_needs_an_isolated_position() {
        let [state, _] = states(0, &[(0, cross(10))]);
        state.available(Some(0), R::Initial, 0, &oracle(), &STORE);
    }

    #[test]
    #[should_panic]
    fn a_position_needs_an_oracle_row() {
        let [state, _] = states(0, &[(3, cross(10))]);
        state.totals(false, R::Initial, 0, &oracle(), &STORE);
    }

    #[test]
    fn deficits_list_the_account_and_isolated_positions() {
        let positions = [(0, cross(10)), (1, isolated(-5, 60)), (2, isolated(-5, 80))];
        for (balance, expected) in [
            (-200, vec![(None, -120), (Some(1), -15)]),
            (0, vec![(Some(1), -15)]),
        ] {
            for state in states(balance, &positions) {
                let found = state.deficits(&USER, R::Initial, 0, &oracle(), &STORE);
                assert!(found.iter().all(|deficit| deficit.user == USER));
                let found: Vec<_> = found.iter().map(|d| (d.asset, d.value.0)).collect();
                assert_eq!(found, expected);
            }
        }
    }
}
