use action_dispatch::accounts::{
    cancellation_calls::MarketCall::*,
    cancellation_inputs::{Additional, Orders, Payload, Slot},
    market_users::{MarketUsers, MarketValue},
    markets::Visit,
    scheduled::{Cancellation, Destination},
};
use std::collections::BTreeMap;

#[test]
fn both_routes_snapshot_unique_unsigned_ids_then_trailing_call() {
    let user = [5; 20];
    let rows = BTreeMap::from([(user, MarketValue([42; 88]))]);
    let slots = [u64::MAX, 7, 0, 7, 1 << 63].map(|id| Slot {
        tag: 0,
        prefix: [0; 188],
        reduce_only: 1,
        body: [0; 47],
        id,
        tail: [0; 3],
    });
    let orders = Orders {
        first: Default::default(),
        indices: (0..6).collect(),
        additional: Additional::Tree(
            [
                (7, Payload::Inline(Default::default(), 0)),
                (3, Payload::Inline(Default::default(), 0)),
            ]
            .into(),
        ),
    };
    for book in [Destination::Spot, Destination::Perpetual(2)] {
        let mut got = vec![];
        let cancel = Cancellation {
            user,
            reason: 15,
            remove_triggers: false,
        };
        book.visit_markets(cancel, Some(1), 2, |visit| {
            book.scheduled_market_calls(
                visit,
                &[MarketUsers::Tree(&rows); 2],
                |market, v| {
                    assert_eq!(market, 1);
                    assert_eq!(v.0[0], 42);
                    (&orders, &slots)
                },
                |call| got.push(call),
            )
        })
        .unwrap();
        let mut expected = [0, 3, 7, 1 << 63, u64::MAX]
            .map(|id| Cancel {
                book,
                market: 1,
                user,
                id,
                reason: 15,
            })
            .to_vec();
        expected.push(AfterOrders {
            book,
            market: 1,
            user,
        });
        assert_eq!(got, expected);
    }
}
#[test]
fn misses_skip_even_the_trailing_call() {
    let user = [1; 20];
    let rows = BTreeMap::from([(user, MarketValue([0; 88]))]);
    let book = Destination::Spot;
    let users = [MarketUsers::Tree(&rows)];
    for visit in [Visit::Triggers(None, user), Visit::Market(0, [0; 20], 15)] {
        book.scheduled_market_calls(visit, &users, |_, _| panic!(), |_| panic!());
    }
    for count in [0, 1, 20, 21, 65] {
        let orders = Orders {
            first: Default::default(),
            indices: Default::default(),
            additional: Additional::Deque(
                (0..count)
                    .map(|id| (id, Payload::Inline(Default::default(), 0)))
                    .collect(),
            ),
        };
        let mut got = vec![];
        book.scheduled_market_calls(
            Visit::Market(0, user, 42),
            &users,
            |_, _| (&orders, &[]),
            |call| got.push(call),
        );
        assert_eq!(
            got.pop(),
            Some(AfterOrders {
                book,
                market: 0,
                user
            })
        );
        assert_eq!(
            got,
            (0..count)
                .map(|id| Cancel {
                    book,
                    market: 0,
                    user,
                    id,
                    reason: 42
                })
                .collect::<Vec<_>>()
        );
    }
}
