mod account;
mod map;
mod meta;
mod rank;

use account::{Account, Position};
use meta::{Meta, Oracle};
use rank::{rank, User};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(rank as fn(u64, bool, &Oracle, &Meta, &User, &Account) -> Option<(f64, User)>);
    black_box(map::AssetMap::<Position>::search as fn(_, _) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::AssetMap;
    use crate::meta::{Leverage, OracleRow};
    use std::collections::{BTreeMap, VecDeque};

    const USER: User = [7; 20];
    const FLOOR: f64 = 1e-8;

    /// The score of a position in asset 20,001. `value` is the account value
    /// that the stand-in for 0x3beb980 returns.
    fn score(size: i64, side: bool, leverage: Leverage, entry: u64, value: i64) -> Option<f64> {
        let position = Position {
            leverage,
            size,
            words: [0; 3],
            entry,
            table: 0,
        };
        let row = |mark| OracleRow {
            prefix: [0; 4],
            mark,
            suffix: [0; 7],
        };
        let oracle = Oracle {
            rows: vec![row(1), row(10)],
        };
        let meta = Meta {
            words: [value as u64, 0, 0, 0],
        };
        let flat = AssetMap::Flat(VecDeque::from([(20_001, position)]));
        let tree = AssetMap::Tree(BTreeMap::from([(20_001, position)]));
        let [a, b] = [flat, tree].map(|positions| {
            let account = Account {
                positions,
                rest: [0; 11],
            };
            assert!(rank(20_000, side, &oracle, &meta, &USER, &account).is_none());
            rank(20_001, side, &oracle, &meta, &USER, &account).map(|(score, user)| {
                assert_eq!(user, USER);
                score
            })
        });
        assert_eq!(a, b);
        a
    }

    #[test]
    fn needs_the_side() {
        let cross = Leverage::Cross(1);
        assert_eq!(score(0, true, cross, 1, 1), None);
        assert_eq!(score(0, false, cross, 1, 1), None);
        assert_eq!(score(5, false, cross, 1, 1), None);
        assert_eq!(score(-5, true, cross, 1, 1), None);
    }

    #[test]
    fn multiplies_leverage_and_profit() {
        // Notional 100 over value 50, and a gain of 20 on 80.
        assert_eq!(
            score(10, true, Leverage::Cross(1), 80, 50),
            Some(2.0 * 0.25)
        );
        // A short gains when its entry is above the notional.
        assert_eq!(
            score(-10, false, Leverage::Cross(1), 125, 50),
            Some(2.0 * 0.2)
        );
        // Isolated value is the notional plus the balance.
        assert_eq!(
            score(10, true, Leverage::Isolated(1, -60), 80, 0),
            Some(2.5 * 0.25)
        );
    }

    #[test]
    fn has_a_floor_for_each_ratio() {
        let cross = Leverage::Cross(1);
        assert_eq!(score(10, true, cross, 100, 50), Some(2.0 * FLOOR));
        assert_eq!(score(10, true, cross, 200, 50), Some(2.0 * FLOOR));
        assert_eq!(score(10, true, cross, 0, 50), Some(2.0 * FLOOR));
        assert_eq!(score(10, true, cross, 80, 0), Some(FLOOR * 0.25));
        assert_eq!(score(10, true, cross, 80, -1), Some(FLOOR * 0.25));
    }

    #[test]
    #[should_panic]
    fn refuses_an_overflowing_notional() {
        score(i64::MAX, true, Leverage::Cross(1), 1, 1);
    }

    #[test]
    #[should_panic]
    fn refuses_an_entry_above_the_signed_maximum() {
        score(1, true, Leverage::Cross(1), 1 << 63, 1);
    }
}
