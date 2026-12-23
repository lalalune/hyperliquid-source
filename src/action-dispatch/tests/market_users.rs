use action_dispatch::accounts::{
    market_users::{MarketUsers, MarketValue, UserRow},
    markets::Visit,
    scheduled::{Cancellation, Destination},
};
use std::collections::{BTreeMap, VecDeque};

fn key(last: u8) -> [u8; 20] {
    let mut user = [0x80; 20];
    user[19] = last;
    user
}

#[test]
fn wrapped_lookup_matches_tree_and_unsigned_key_order() {
    assert_eq!(std::mem::size_of::<UserRow>(), 0x70);
    assert_eq!(std::mem::offset_of!(UserRow, value), 0x18);
    assert_eq!(std::mem::size_of::<MarketValue>(), 0x58);
    let mut rows = VecDeque::with_capacity(64);
    let mut tree = BTreeMap::new();
    assert!(MarketUsers::Deque(&rows).lookup(&key(0)).is_none());
    for n in 0..96u8 {
        if rows.len() == 64 {
            let old: UserRow = rows.pop_front().unwrap();
            tree.remove(&old.user);
        }
        let user = key(2 * n);
        rows.push_back(UserRow {
            user,
            value: MarketValue([n; 88]),
        });
        tree.insert(user, MarketValue([n; 88]));
        for byte in 0..=255 {
            let expected = (byte % 2 == 0 && (n.saturating_sub(63)..=n).contains(&(byte / 2)))
                .then_some(byte / 2);
            for map in [MarketUsers::Deque(&rows), MarketUsers::Tree(&tree)] {
                assert_eq!(map.lookup(&key(byte)).map(|v| v.0[0]), expected);
            }
        }
    }
    assert_eq!(rows.as_slices().1.len(), 32);
    let mut other = key(128);
    other[0] ^= 1;
    assert!(MarketUsers::Deque(&rows).lookup(&other).is_none());
}

#[test]
fn visitor_skips_misses_and_keeps_trigger_out_of_market_index() {
    let user = key(255);
    let empty = VecDeque::new();
    let rows = VecDeque::from([UserRow {
        user,
        value: MarketValue([9; 88]),
    }]);
    let tree = BTreeMap::from([(user, MarketValue([7; 88]))]);
    let book = [
        MarketUsers::Deque(&empty),
        MarketUsers::Tree(&tree),
        MarketUsers::Deque(&rows),
    ];
    let cancel = Cancellation {
        user,
        reason: 15,
        remove_triggers: true,
    };
    for dest in [Destination::Spot, Destination::Perpetual(0)] {
        let mut seen = vec![];
        dest.visit_markets(cancel, None, book.len(), |event| {
            if let Some(value) = event.market_user(&book) {
                seen.push(value.0[0]);
            } else {
                assert!(matches!(
                    event,
                    Visit::Market(0, _, 15) | Visit::Triggers(None, _)
                ));
            }
        })
        .unwrap();
        assert_eq!(seen, [7, 9]);
    }
}
