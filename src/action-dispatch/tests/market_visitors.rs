use action_dispatch::{
    accounts::{
        markets::{MissingMarket, Visit::*},
        scheduled::{Cancellation, Destination::*},
        AccountState,
    },
    schedule_cancel::{Entry, Moment},
};

const USER: [u8; 20] = *b"0123456789ABCDEFGHIJ";
const REQUEST: Cancellation = Cancellation {
    user: USER,
    reason: 255,
    remove_triggers: true,
};

#[test]
fn scheduled_sweep_restarts_at_each_book_and_skips_triggers() {
    let mut state = AccountState::default();
    let now = Moment::new(1, 0, 0).unwrap();
    state.scheduled_cancels.entries.insert(
        USER,
        Entry {
            deadline: Some(now),
            fired_count: 0,
        },
    );
    let mut trace = Vec::new();
    state
        .expire_scheduled_cancels(now, now, &[1, 0, 1], 2, |dest, request| {
            let count = match dest {
                Perpetual(n) => [0, 2][n],
                Spot => 1,
            };
            dest.visit_markets(request, None, count, |event| trace.push((dest, event)))
                .unwrap();
        })
        .unwrap();
    let pair = [
        (Perpetual(1), Market(0, USER, 15)),
        (Perpetual(1), Market(1, USER, 15)),
    ];
    assert_eq!(
        trace,
        [
            pair[0],
            pair[1],
            pair[0],
            pair[1],
            (Spot, Market(0, USER, 15))
        ]
    );
}

#[test]
fn local_index_is_only_for_the_market_call() {
    for (asset, index) in [(9999, 9999), (10000, 0), (10001, 1), (u64::MAX, 1615)] {
        let mut events = Vec::new();
        Perpetual(5)
            .visit_markets(REQUEST, Some(asset), index + 1, |e| events.push(e))
            .unwrap();
        assert_eq!(
            events,
            [Market(index, USER, 255), Triggers(Some(asset), USER)]
        );
        assert_eq!(
            Perpetual(5).visit_markets(REQUEST, Some(asset), index, |_| panic!()),
            Err(MissingMarket(index as u64))
        );
    }
    assert_eq!(
        Spot.visit_markets(REQUEST, Some(u64::MAX), 10000, |_| panic!()),
        Err(MissingMarket(u64::MAX))
    );
    let mut events = Vec::new();
    Spot.visit_markets(REQUEST, Some(10000), 10001, |e| events.push(e))
        .unwrap();
    assert_eq!(
        events,
        [Market(10000, USER, 255), Triggers(Some(10000), USER)]
    );
}

#[test]
fn empty_vector_still_reaches_trigger_guard() {
    for book in [Spot, Perpetual(0)] {
        for count in 0..=2 {
            let mut events = Vec::new();
            book.visit_markets(REQUEST, None, count, |e| events.push(e))
                .unwrap();
            assert_eq!(events.pop(), Some(Triggers(None, USER)));
            assert_eq!(
                events,
                [Market(0, USER, 255), Market(1, USER, 255)][..count]
            );
        }
    }
}
