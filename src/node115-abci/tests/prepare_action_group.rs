//! RE-009 node #115 group mapper, both copies of the state.rs:340 worker.
use node115_abci::actions::prepare_action_group;
use std::cell::Cell;
use std::rc::Rc;

#[test]
fn mixed_rows_keep_action_reference_index_and_first_error() {
    let actions = [10, 11, 12, 13];
    let checked = Cell::new(0u32);
    let original = Box::new(111);
    let before = std::ptr::from_ref(&*original);
    let statuses = vec![None, Some(original), None, Some(Box::new(113))];
    let result = prepare_action_group(&actions, statuses, |value| {
        checked.set(checked.get() | (1 << (value - 10)));
        (*value == 12).then(|| Box::new(212))
    });
    assert_eq!(checked.get(), 0b0101);
    let expected = [None, Some(111), Some(212), Some(113)];
    assert_eq!(result.len(), actions.len());
    for (i, row) in result.iter().enumerate() {
        assert!(std::ptr::eq(row.action, &actions[i]));
        assert_eq!(row.status.index, i);
        assert_eq!(row.status.error.as_deref().copied(), expected[i]);
    }
    assert!(std::ptr::eq(
        before,
        result[1].status.error.as_deref().unwrap()
    ));
}

#[test]
fn no_check_for_empty_or_rejected_groups() {
    let never = |_: &u8| -> Option<u16> { panic!("unexpected check") };
    assert!(prepare_action_group(&[], vec![], never).is_empty());
    let rows = prepare_action_group(&[1, 2], vec![Some(0), Some(0x1a1)], never);
    assert_eq!(rows[0].status.error, Some(0));
    assert_eq!(rows[1].status.error, Some(0x1a1));
}

#[test]
fn unequal_lengths_fail_before_checking_any_item() {
    for (left, right) in [(0, 1), (1, 0), (2, 1), (1, 2)] {
        let calls = Cell::new(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = prepare_action_group(&vec![0; left], vec![None; right], |_| {
                calls.set(calls.get() + 1);
                None::<u8>
            });
        }));
        assert!(result.is_err());
        assert_eq!(calls.get(), 0);
    }
}

#[test]
fn unwind_releases_written_and_unconsumed_rows() {
    let token = Rc::new(());
    let result = std::panic::catch_unwind(|| {
        let prior = vec![Some(token.clone()), None, None, Some(token.clone())];
        let _ = prepare_action_group(&[1, 2, 3, 4], prior, |item| {
            assert_ne!(*item, 3);
            Some(token.clone())
        });
    });
    assert!(result.is_err());
    assert_eq!(Rc::strong_count(&token), 1);
}

#[test]
fn iterator_returns_each_borrow_and_consumes_only_the_failed_group() {
    use node115_abci::actions::prepare_action_groups;
    let empty = vec![];
    let batch = vec![3, 5];
    let token = Rc::new(());
    let calls = Cell::new(0);
    let groups = vec![
        (&empty, vec![]),
        (&batch, vec![Some(token.clone())]),
        (&batch, vec![Some(token.clone()), None]),
    ];
    let mut mapped = prepare_action_groups(groups, |_| {
        calls.set(calls.get() + 1);
        None
    });
    let (first, rows) = mapped.next().unwrap();
    assert!(std::ptr::eq(first, &empty) && rows.is_empty());
    assert_eq!(Rc::strong_count(&token), 3);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mapped.next()));
    assert!(failed.is_err());
    assert_eq!(Rc::strong_count(&token), 2);
    assert_eq!(calls.get(), 0);
    let (last, rows) = mapped.next().unwrap();
    assert!(std::ptr::eq(last, &batch));
    assert_eq!(rows.len(), 2);
    assert!(std::ptr::eq(rows[1].action, &batch[1]));
    assert_eq!(rows[1].status.index, 1);
    assert_eq!(calls.get(), 1);
    assert!(mapped.next().is_none());
    drop(rows);
    assert_eq!(Rc::strong_count(&token), 1);
}
