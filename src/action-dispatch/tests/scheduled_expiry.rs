use action_dispatch::{
    accounts::{
        scheduled::{Destination::*, MissingBook},
        AccountState,
    },
    schedule_cancel::{Entry, Moment},
};

fn moment(day: i32, ns: u32) -> Moment {
    Moment::new(day, 0, ns).unwrap()
}

fn state() -> AccountState {
    let mut state = AccountState::default();
    for (key, fired_count, deadline) in [
        (1, 9, Some(moment(1, 1))),
        (2, u64::MAX, Some(moment(0, 0))),
        (3, 8, Some(moment(1, 2))),
        (4, 7, None),
    ] {
        state.scheduled_cancels.entries.insert(
            [key; 20],
            Entry {
                fired_count,
                deadline,
            },
        );
    }
    state
}

#[test]
fn due_users_visit_vector_order_then_spot_before_reset() {
    let mut state = state();
    let mut visits = [Vec::new(), Vec::new()];
    state
        .expire_scheduled_cancels(
            moment(0, 0),
            moment(1, 1),
            &[2, 0, 2, 1, 0],
            3,
            |book, call| {
                assert_eq!((call.reason, call.remove_triggers), (15, false));
                assert_eq!(call.user, [call.user[0]; 20]);
                visits[usize::from(call.user[0] - 1)].push(book);
            },
        )
        .unwrap();
    for seen in visits {
        assert_eq!(
            seen,
            [
                Perpetual(2),
                Perpetual(0),
                Perpetual(2),
                Perpetual(1),
                Perpetual(0),
                Spot
            ]
        );
    }
    let entries = &state.scheduled_cancels.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[&[3; 20]],
        Entry {
            fired_count: 0,
            deadline: Some(moment(1, 2))
        }
    );
}

#[test]
fn no_dex_still_visits_spot_and_only_date_advance_resets() {
    let mut state = state();
    for (day, count) in [(1, 2), (2, 0), (0, 0)] {
        let mut seen = 0;
        state
            .expire_scheduled_cancels(moment(day, 0), moment(1, 1), &[], 0, |book, _| {
                assert_eq!(book, Spot);
                seen += 1;
            })
            .unwrap();
        assert_eq!(seen, count);
        let entries = &state.scheduled_cancels.entries;
        if day == 0 {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[&[3; 20]].fired_count, 0);
        } else {
            assert_eq!(entries[&[1; 20]].fired_count, 10);
            assert_eq!(entries[&[2; 20]].fired_count, u64::MAX);
            assert_eq!(entries[&[4; 20]].fired_count, 7);
        }
    }
}

#[test]
fn bad_index_stops_after_prefix_with_all_due_writes_and_no_reset() {
    for bad in [2, u64::MAX] {
        let mut state = state();
        let mut seen = Vec::new();
        let result = state.expire_scheduled_cancels(
            moment(0, 0),
            moment(1, 1),
            &[1, bad, 0],
            2,
            |book, _| seen.push(book),
        );
        assert_eq!(result, Err(MissingBook(bad)));
        assert_eq!(seen, [Perpetual(1)]);
        let entries = &state.scheduled_cancels.entries;
        assert_eq!(
            entries[&[1; 20]],
            Entry {
                fired_count: 10,
                deadline: None
            }
        );
        assert_eq!(
            entries[&[2; 20]],
            Entry {
                fired_count: u64::MAX,
                deadline: None
            }
        );
        assert_eq!(entries[&[3; 20]].fired_count, 8);
    }
}
