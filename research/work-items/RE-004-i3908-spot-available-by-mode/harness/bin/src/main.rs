//! Keeps the function alive for the comparison build, and tests it.
use l1::spot::{available_by_mode, other_users};
use std::hint::black_box;

fn main() {
    black_box(available_by_mode as fn(_, &_) -> _);
    black_box(other_users as fn(&_, &_, &_));
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;
    use l1::qtys::Wei;
    use l1::spot::*;
    use std::collections::{BTreeMap, VecDeque};

    const USER: Address = Address([7; 20]);

    fn spot(large: bool) -> SpotClearinghouse {
        let rows = (0..40).map(|i| (3 * i, Balance { total: 100 * i, hold: 60 * i, entry_ntl: 0 }));
        let rows = rows.chain([(1000, Balance { total: 5, hold: 6, entry_ntl: 0 })]);
        let balances = if large { L1Map::Large(rows.collect::<BTreeMap<_, _>>()) } else { L1Map::Small(rows.collect::<VecDeque<_>>()) };
        SpotClearinghouse { head: [0; 0x370], user_states: IndexMap::from([(USER, UserSpot { balances, rest: [0; 6] })]) }
    }

    #[test]
    fn total_minus_hold_from_both_map_forms() {
        for large in [false, true] {
            let spot = spot(large);
            let get = |mode, user: &Address, token: u64| available_by_mode(mode, &Context { spot: &spot, user, token: &token });
            for i in 0..40 {
                assert_eq!(get(Mode::First, &USER, 3 * i), Amount::First(Wei(40 * i)));
                assert_eq!(get(Mode::Second, &USER, 3 * i), Amount::Second(Wei(40 * i)));
            }
            assert_eq!(get(Mode::First, &USER, 4), Amount::First(Wei(0)), "unknown token");
            assert_eq!(get(Mode::Second, &Address([8; 20]), 3), Amount::Second(Wei(0)), "unknown user");
            assert_eq!(get(Mode::First, &USER, 1000), Amount::First(Wei(0)), "hold above total");
        }
    }

    #[test]
    fn other_modes_read_no_balance() {
        let spot = spot(true);
        let ctx = Context { spot: &spot, user: &USER, token: &3 };
        assert_eq!(available_by_mode(Mode::None, &ctx), Amount::None);
        assert_eq!(available_by_mode(Mode::Last, &ctx), Amount::Last);
    }
}
