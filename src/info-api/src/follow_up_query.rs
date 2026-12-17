//! Two-step `/info` reply (`abci_state_info_handler.rs:714`, node #115 `0x29698d0`).
//!
//! A first query returns a body and, optionally, the id for a second query. The second query runs
//! only when that id is present; its empty reply leaves the detail absent without failing the first.

/// Arguments of both queries. The second query replaces only the id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query<'a> {
    pub id: u64,
    pub flag: bool,
    pub label: &'a str,
}

/// First body plus the id for the second query.
pub type FirstBody<B> = (B, Option<u64>);

/// Runs `first`, then `second` when the first body names a follow-up id.
///
/// `first` returns `None` for no reply and `Some(None)` for a reply without a body. Both end here.
pub fn query_with_follow_up<'a, B, D>(
    query: Query<'a>,
    first: impl FnOnce(Query<'a>) -> Option<Option<FirstBody<B>>>,
    second: impl FnOnce(Query<'a>) -> Option<D>,
) -> Option<(B, Option<D>)> {
    let (body, next) = first(query)??;
    Some((body, next.and_then(|id| second(Query { id, ..query }))))
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: Query<'static> = Query {
        id: 7,
        flag: true,
        label: "info",
    };

    #[test]
    fn missing_first_reply_or_body_skips_the_second_query() {
        for reply in [None, Some(None::<FirstBody<u8>>)] {
            let result = query_with_follow_up(
                QUERY,
                |_| reply,
                |_| -> Option<u8> { panic!("second query") },
            );
            assert_eq!(result, None);
        }
    }

    #[test]
    fn body_without_follow_up_is_returned_alone() {
        let result = query_with_follow_up(
            QUERY,
            |_| Some(Some((3u8, None))),
            |_| -> Option<u8> { panic!("second query") },
        );
        assert_eq!(result, Some((3, None)));
    }

    #[test]
    fn follow_up_replaces_only_the_id() {
        for id in [0, 9, u64::MAX] {
            let mut seen = Vec::new();
            let result = query_with_follow_up(
                QUERY,
                |q| {
                    assert_eq!(q, QUERY);
                    Some(Some((3u8, Some(id))))
                },
                |q| {
                    seen.push(q);
                    Some("detail")
                },
            );
            assert_eq!(result, Some((3, Some("detail"))));
            assert_eq!(seen, [Query { id, ..QUERY }]);
        }
    }

    #[test]
    fn empty_second_reply_keeps_the_body() {
        let result = query_with_follow_up(QUERY, |_| Some(Some((3u8, Some(9)))), |_| None::<u8>);
        assert_eq!(result, Some((3, None)));
    }
}
