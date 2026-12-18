use book::{Requirement, Store};
use margin::oracle::Oracle;
use margin::qty::Signed;
use margin::state::{Deficit, Totals, UserState};
use std::hint::black_box;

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

#[cfg(test)]
mod available_boundary_controls {
    use super::*;
    use book::{Leverage,Position,EVENTS};
    use margin::oracle::Row;
    use rows::{AssetMap,Positions};
    use std::collections::{BTreeMap,VecDeque};
    use std::num::NonZeroU32;
    fn state(balance:i64, positions:AssetMap<Position>)->UserState {
        UserState {positions:Positions(positions),words:[0;5],balance:Signed(balance)}
    }
    fn oracle(mark:u64)->Oracle {
        Oracle {rows:vec![Row {prefix:[0;4],mark,suffix:[0;7]}]}
    }
    #[test]
    fn empty_account_and_missing_asset_signed_endpoints() {
        for balance in [i64::MIN,i64::MIN+1,-1,0,1,i64::MAX-1,i64::MAX] {
            for positions in [AssetMap::Flat(VecDeque::new()),AssetMap::Tree(BTreeMap::new())] {
                let user=state(balance,positions);
                assert_eq!(user.available(None,R::Maintenance,0,&oracle(0),&Store(0)).0,balance);
                assert_eq!(user.available(Some(u64::MAX),R::Maintenance,0,&oracle(0),&Store(0)).0,0);
            }
        }
    }
    #[test]
    fn isolated_subtraction_wide_reference_and_saturation_event() {
        let mut cases=0;
        // Summary is a declared stand-in. This checks the available wrapper's
        // signed conversion/subtraction, not target maintenance-tier arithmetic.
        for value in [i64::MIN,i64::MIN+1,-100,-1,0,1,100,i64::MAX-1,i64::MAX] {
            for signed in [-100,-1,0,1,100] {
                let balance=i128::from(value)-i128::from(signed);
                if balance<i128::from(i64::MIN)||balance>i128::from(i64::MAX) {continue;}
                for leverage in [1,2,127,u32::MAX] {
                    let position=Position {leverage:Leverage::Isolated(NonZeroU32::new(leverage).unwrap(),balance as i64),size:signed,words:[0;5]};
                    for positions in [AssetMap::Flat([(0,position)].into()),AssetMap::Tree([(0,position)].into())] {
                        let user=state(0,positions);EVENTS.set(0);
                        let required=signed.unsigned_abs()/u64::from(leverage);
                        let expected=i128::from(value)-i128::from(required);
                        assert_eq!(user.available(Some(0),R::Initial,0,&oracle(1),&Store(0)).0,expected.clamp(i128::from(i64::MIN),i128::from(i64::MAX)) as i64);
                        assert_eq!(EVENTS.get(),usize::from(expected<i128::from(i64::MIN)) as u64);
                        cases+=1;
                    }
                }
            }
        }
        assert_eq!(cases,312);
    }
    #[test]
    fn unsigned_requirement_cannot_silently_wrap() {
        let p=Position {leverage:Leverage::Isolated(NonZeroU32::MIN,0),size:i64::MIN,words:[0;5]};
        for positions in [AssetMap::Flat([(0,p)].into()),AssetMap::Tree([(0,p)].into())] {
            let user=state(0,positions);
            assert!(std::panic::catch_unwind(||user.available(Some(0),R::Initial,0,&oracle(1),&Store(0))).is_err());
        }
    }
}
