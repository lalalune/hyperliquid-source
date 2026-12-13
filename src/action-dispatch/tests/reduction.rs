//! Check the two vector predicates independently of the later admission checks.
use action_dispatch::dispatch::{Action, Modification, Nested, OrderRow, Rows};

type Request = Action<(), ()>;

fn wrap(inner: Request) -> Request {
    Action::MultiSig(Nested {
        prefix: [u64::MAX; 3],
        inner: Box::new(inner),
    })
}

fn modifications(count: usize, blocked: Option<usize>) -> Request {
    Request::BatchModify(Rows(
        (0..count)
            .map(|i| Modification {
                prefix: [0; 78],
                flag: Some(i) != blocked,
                tail: 0xff,
            })
            .collect(),
    ))
}

fn orders(count: usize, blocked: Option<usize>) -> Request {
    Request::Order(Rows(
        (0..count)
            .map(|i| OrderRow {
                prefix: [0; 54],
                flag: Some(i) != blocked,
                tail: 0xff,
            })
            .collect(),
    ))
}

#[test]
fn empty_and_mixed_flags_survive_nested_signatures() {
    for rows in [orders, modifications] {
        for n in [0, 1, 3] {
            for blocked in std::iter::once(None).chain((0..n).map(Some)) {
                let expected = u8::from(blocked.is_none());
                assert_eq!(rows(n, blocked).reduction_flag(), expected);
                assert_eq!(wrap(wrap(rows(n, blocked))).reduction_flag(), expected);
            }
        }
    }
}

#[test]
fn only_batch_modify_discards_the_length_error_before_testing_any_row() {
    for n in [10_000, 10_001] {
        for blocked in [None, Some(0), Some(n - 1)] {
            assert_eq!(
                wrap(modifications(n, blocked)).reduction_flag(),
                u8::from(n == 10_001 || blocked.is_none())
            );
            assert_eq!(
                wrap(orders(n, blocked)).reduction_flag(),
                u8::from(blocked.is_none())
            );
        }
    }
}
