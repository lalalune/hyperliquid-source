mod account;
mod map;
mod meta;
mod state;
mod users;

use account::{Account, Position};
use funds::Error;
use state::State;
use std::hint::black_box;
use users::{User, Users};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(State::add_margin as fn(&mut State, &User, u64, f64) -> Result<(), Error>);
    black_box(map::AssetMap::<Position>::search as fn(_, _) -> _);
    black_box(Users::get as for<'a> fn(&'a Users, &User) -> Option<&'a Account>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::AssetMap;
    use crate::meta::{AssetRow, Leverage, Meta, Mode, OracleRow};
    use funds::MOVED;
    use std::collections::{BTreeMap, VecDeque};

    const USER: User = [7; 20];

    /// Dex 1 with the mark 10 for three assets. The last has another mode.
    fn state(positions: Option<AssetMap<Position>>) -> State {
        let asset = |mode| AssetRow {
            words: [0; 3],
            word_18: 0,
            mode,
        };
        let row = || OracleRow {
            prefix: [0; 4],
            mark: 10,
            suffix: [0; 7],
        };
        let rows = positions.map(|positions| Account {
            positions,
            rest: [0; 11],
        });
        let assets = vec![asset(Mode::M2), asset(Mode::M2), asset(Mode::M1)];
        State {
            meta: Meta {
                assets,
                words: [0; 7],
                dex: 1,
                last: 0,
            },
            users: Users {
                rows: rows.into_iter().collect(),
                rest: [0; 6],
            },
            words: [0; 20],
            oracle: vec![row(), row(), row()],
        }
    }

    /// The amount moved for a position in this asset, or the error.
    fn add_margin(asset: u64, size: i64, leverage: Leverage, target: f64) -> Result<i64, Error> {
        let position = Position {
            leverage,
            size,
            words: [0; 5],
        };
        let flat = AssetMap::Flat(VecDeque::from([(asset, position)]));
        let tree = AssetMap::Tree(BTreeMap::from([(asset, position)]));
        let mut moved = [0; 2];
        for (positions, moved) in [flat, tree].into_iter().zip(&mut moved) {
            MOVED.set(0);
            state(Some(positions)).add_margin(&USER, asset, target)?;
            *moved = MOVED.get();
        }
        assert_eq!(moved[0], moved[1]);
        Ok(moved[0])
    }

    #[test]
    fn moves_what_is_missing() {
        // Notional 100 and balance -40 are worth 60. Leverage 0.5 needs 200.
        let isolated = Leverage::Isolated(1, -40);
        assert!(matches!(add_margin(10_001, 10, isolated, 0.5), Ok(140)));
        assert!(matches!(add_margin(10_001, 10, isolated, 1.0), Ok(40)));
        // A short of notional -100 with balance 180 is worth 80.
        assert!(matches!(
            add_margin(10_001, -10, Leverage::Isolated(1, 180), 1.0),
            Ok(20)
        ));
    }

    #[test]
    fn moves_nothing_otherwise() {
        assert!(matches!(
            add_margin(10_001, 10, Leverage::Isolated(1, 0), 1.0),
            Ok(0)
        ));
        assert!(matches!(
            add_margin(10_001, 10, Leverage::Isolated(1, 1), 1.0),
            Ok(0)
        ));
        assert!(matches!(
            add_margin(10_001, 10, Leverage::Cross(1), 0.5),
            Ok(0)
        ));
        MOVED.set(0);
        assert!(state(None).add_margin(&USER, 10_001, 0.5).is_ok());
        assert_eq!(MOVED.get(), 0);
    }

    #[test]
    fn returns_errors() {
        let isolated = Leverage::Isolated(1, -40);
        assert!(matches!(
            add_margin(10_001, 10, isolated, 0.49),
            Err(Error::E46)
        ));
        assert!(matches!(
            add_margin(10_001, 10, isolated, 1.01),
            Err(Error::E46)
        ));
        assert!(matches!(
            add_margin(10_002, 10, isolated, 1.0),
            Err(Error::E14E)
        ));
        let debt = Leverage::Isolated(1, -i64::MAX);
        assert!(matches!(add_margin(10_001, 10, debt, 0.5), Err(Error::EC4)));
        assert!(matches!(
            add_margin(10_000, 10, isolated, 1.0),
            Err(Error::E1A1(1, _))
        ));
    }

    #[test]
    fn takes_a_leverage_that_is_not_a_number() {
        // The scaled notional is then zero, below the value.
        assert!(matches!(
            add_margin(10_001, 10, Leverage::Isolated(1, -40), f64::NAN),
            Ok(0)
        ));
    }

    #[test]
    #[should_panic]
    fn needs_a_known_asset() {
        let _ = state(None).add_margin(&USER, 20_000, 1.0);
    }
}
