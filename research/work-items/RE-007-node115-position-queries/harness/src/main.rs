mod account;
mod map;
mod meta;
mod state;
mod users;

use account::Account;
use state::{Mode, State, Status};
use std::hint::black_box;
use users::{User, Users};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(State::size as fn(&State, &User, u64) -> i64);
    black_box(State::word_30 as fn(&State, u64, &User) -> Option<u64>);
    black_box(State::is_exactly as fn(&State, &User, u64, u64, bool) -> bool);
    black_box(State::check_cross as fn(&State, &User, u64, bool, Mode) -> Status);
    black_box(Users::get as for<'a> fn(&'a Users, &User) -> Option<&'a Account>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Position;
    use crate::map::AssetMap;
    use crate::meta::{AssetRow, Leverage, Meta};
    use std::collections::{BTreeMap, VecDeque};

    const USER: User = [7; 20];

    fn position(size: i64, leverage: Leverage) -> Position {
        Position {
            leverage,
            size,
            words: [0; 3],
            word_30: size.unsigned_abs() + 1,
            last: 0,
        }
    }

    /// Dex 2 has two assets and the second is only isolated.
    fn state(positions: Option<AssetMap<Position>>) -> State {
        let row = |only_isolated| AssetRow {
            words: [0; 3],
            word_18: 0,
            only_isolated,
        };
        let rows = positions.map(|positions| Account {
            positions,
            rest: [0; 11],
        });
        State {
            meta: Meta {
                assets: vec![row(false), row(true)],
                words: [0; 7],
                dex: 2,
                last: 0,
            },
            users: Users {
                rows: rows.into_iter().collect(),
                rest: [0; 6],
            },
            words: [0; 90],
            limits: Some(String::new()),
        }
    }

    fn held() -> [(u64, Position); 2] {
        [
            (20_000, position(-5, Leverage::Isolated(3, 1))),
            (20_001, position(8, Leverage::Cross(2))),
        ]
    }

    fn states() -> [State; 2] {
        [
            state(Some(AssetMap::Flat(VecDeque::from(held())))),
            state(Some(AssetMap::Tree(BTreeMap::from(held())))),
        ]
    }

    #[test]
    fn reads_a_position_from_either_map() {
        for state in states() {
            assert_eq!(
                [20_000, 20_001, 20_002].map(|a| state.size(&USER, a)),
                [-5, 8, 0]
            );
            assert_eq!(state.word_30(20_000, &USER), Some(6));
            assert_eq!(state.word_30(20_002, &USER), None);
        }
        assert_eq!(state(None).size(&USER, 20_000), 0);
    }

    #[test]
    fn compares_the_signed_size() {
        for state in states() {
            assert!(state.is_exactly(&USER, 20_000, 5, false));
            assert!(!state.is_exactly(&USER, 20_000, 5, true));
            assert!(state.is_exactly(&USER, 20_001, 8, true));
            assert!(!state.is_exactly(&USER, 20_001, 7, true));
            assert!(state.is_exactly(&USER, 20_002, 0, true));
        }
    }

    #[test]
    #[should_panic]
    fn refuses_a_quantity_above_the_signed_maximum() {
        state(None).is_exactly(&USER, 20_000, 1 << 63, true);
    }

    fn check(state: &State, asset: u64, flag: bool, mode: Mode) -> u8 {
        match state.check_cross(&USER, asset, flag, mode) {
            Status::V21 => 21,
            Status::V22 => 22,
            Status::Passed => 27,
            _ => unreachable!(),
        }
    }

    #[test]
    fn checks_the_margin_mode() {
        let modes = [
            (false, Mode::M0),
            (false, Mode::M1),
            (true, Mode::M1),
            (false, Mode::M2),
        ];
        let all = |state: &State, asset| modes.map(|(flag, mode)| check(state, asset, flag, mode));
        for mut state in states() {
            // The position decides before the asset.
            assert_eq!(all(&state, 20_000), [27; 4]);
            assert_eq!(all(&state, 20_001), [22, 21, 27, 27]);
            state.limits = None;
            assert_eq!(all(&state, 20_001), [27; 4]);
        }
        assert_eq!(all(&state(None), 20_000), [22, 21, 27, 27]);
        assert_eq!(all(&state(None), 20_001), [27; 4]);
    }

    #[test]
    #[should_panic]
    fn needs_a_known_asset() {
        check(&state(None), 30_000, false, Mode::M0);
    }
}
