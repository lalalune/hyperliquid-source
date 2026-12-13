use node115_abci::actions::{ActionMembership, ActionState, ItemResult, PreparedAction};

fn action(key: u8) -> PreparedAction<u8> {
    PreparedAction {
        tag: 0x1a2,
        inline: [key; 20],
        descriptor: [key + 10; 20],
        payload: key,
    }
}

#[test]
fn distinct_keys_short_circuit_at_the_correct_gate_and_all_items_consume_an_index() {
    let mut counters = ActionState {
        index_tag: 0x100000001,
        index: 4,
        checks: 4,
        successful_checks: 7,
    };
    let membership = ActionMembership {
        inline_keys: [[1; 20]].into(),
        descriptor_keys: [[12; 20], [3; 20]].into(),
    };
    let mut rows: Vec<_> = (1..=5).map(action).collect();
    rows[4].tag = 0x123;
    let mut fallback_keys = vec![];
    let result = counters.execute_group(
        true,
        &rows,
        &membership,
        |key| {
            fallback_keys.push(*key);
            if key == &[4; 20] { 1 } else { 2 }
        },
        |_, payload| if payload == Some(&4) { 0x888 } else { 0x1a2 },
        |s, &payload| (s.index, payload),
    );
    assert_eq!(result.precheck, Some(0x1a2));
    assert_eq!(fallback_keys, [[3; 20], [4; 20]]);
    assert_eq!(
        result.items,
        [
            ItemResult::Continued((4, 1)),
            ItemResult::Continued((5, 2)),
            ItemResult::Rejected(0x36),
            ItemResult::InnerRejected(0x888),
            ItemResult::InputVariant(0x123)
        ]
    );
    assert_eq!((counters.index_tag, counters.index), (0x100000001, 9));
    assert_eq!((counters.checks, counters.successful_checks), (8, 10));
}

#[test]
fn group_rejection_keeps_only_the_attempted_precheck_store() {
    for predicate in [false, true] {
        let mut counters = ActionState {
            index_tag: 2,
            index: 9,
            checks: 4,
            successful_checks: 7,
        };
        let r = counters.execute_group(
            predicate,
            &[action(1), action(2)],
            &ActionMembership::default(),
            |_| panic!("lookup after rejection"),
            |s, item| {
                assert!(predicate && item.is_none());
                assert_eq!((s.checks, s.successful_checks), (5, 7));
                0x123
            },
            |_, _| -> () { panic!("continued after rejection") },
        );
        assert_eq!(r.precheck, predicate.then_some(0x123));
        assert_eq!(
            r.items,
            [ItemResult::Rejected(0xc6), ItemResult::Rejected(0xc6)]
        );
        assert_eq!((counters.index_tag, counters.index), (1, 2));
        assert_eq!(
            (counters.checks, counters.successful_checks),
            (4 + u64::from(predicate), 7)
        );
    }
}

#[test]
fn precheck_and_item_increment_both_saturating_counters_independently() {
    for start in [0, u64::MAX - 1, u64::MAX] {
        let mut counters = ActionState {
            index_tag: 1,
            index: start,
            checks: start,
            successful_checks: start,
        };
        counters.execute_group(
            true,
            &[action(1)],
            &ActionMembership::default(),
            |_| 1,
            |_, _| 0x1a2,
            |_, _| (),
        );
        assert_eq!(
            (counters.checks, counters.successful_checks),
            (start.saturating_add(2), start.saturating_add(2))
        );
        assert_eq!(counters.index, start.saturating_add(1));
    }
}
