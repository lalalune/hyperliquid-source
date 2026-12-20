//! #115 request lifetime at the end of a state-machine step.
use node115_consensus::{
    commit::TwoChainCommitStore,
    round_progression::PACKED_DATE_TIME_MAX,
    voting::{
        ProposalStep,
        request::{
            ExpiredRequest, PruneReport, prune_if_due,
            state::{RequestBook, RequestTime, complete},
            timed_requests,
        },
    },
};

const DAY: i32 = 0xfd55ea;

fn submit(book: &mut RequestBook, key: u8, at: RequestTime, word: u64) -> bool {
    let mut actions = Vec::new();
    timed_requests(book, &mut actions, at, word).submit_proposal(
        &ProposalStep::<()>::RequestAncestor {
            hash: [key; 32],
            argument: 5,
        },
    );
    !actions.is_empty()
}

#[test]
fn pending_miss_can_be_requested_again_only_after_the_sweep() {
    let mut store = TwoChainCommitStore::default();
    let mut requests = RequestBook::new();
    let mut actions = Vec::new();
    let key = [7; 32];
    let mut previous = None;
    // Request handling precedes cleanup. The step doing the removal does
    // not emit a retry or retroactively accept a suppressed request.
    for (sec, ns, word, pending) in [
        (0, 0, 18, true),
        (60, 0, 19, true),
        (60, 1, 20, false),
        (60, 2, 21, true),
    ] {
        let now = (DAY, sec, ns);
        let _ = store.try_two_chain_commit_with_requests(
            &key,
            timed_requests(&mut requests, &mut actions, now, word),
        );
        let report = prune_if_due(&mut requests, &mut previous, now);
        match word {
            18 => assert_eq!(
                report,
                Some(PruneReport {
                    before: 1,
                    after: 1,
                    pending: vec![]
                })
            ),
            20 => assert_eq!(
                report,
                Some(PruneReport {
                    before: 1,
                    after: 0,
                    pending: vec![ExpiredRequest {
                        after_round: 18,
                        until_block_hash: key
                    }]
                })
            ),
            _ => assert_eq!(report, None),
        }
        assert_eq!(requests.contains_key(&key), pending);
    }
    assert_eq!(previous, Some((DAY, 60, 1)));
    assert_eq!(actions.iter().map(|a| a.word).collect::<Vec<_>>(), [18, 21]);
    assert_eq!(requests[&key].requested_at, (DAY, 60, 2));
}

#[test]
fn removal_uses_request_time_and_only_reports_pending_ranges() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<ExpiredRequest>(), 40);
    assert_eq!(offset_of!(ExpiredRequest, until_block_hash), 0);
    assert_eq!(offset_of!(ExpiredRequest, after_round), 32);
    let mut book = RequestBook::new();
    let mut last = None;
    // Descending insertion order. Key 3 completes long after its request.
    for (key, at, word) in [
        (5, (DAY, 30, 0), u64::MAX),
        (4, (DAY, 30, 1), 8),
        (3, (DAY, 5, 0), 6),
        (2, (DAY, 0, 1), 0),
        (1, (DAY, 31, 0), 12),
    ] {
        assert!(submit(&mut book, key, at, word));
    }
    assert!(complete(&mut book, [3; 32], (DAY, 59, 0)).is_some());
    assert!(!submit(&mut book, 2, (DAY, 59, 0), 99));
    let before = book.clone();
    let result = prune_if_due(&mut book, &mut last, (DAY, 60, 1)).unwrap();
    assert_eq!((result.before, result.after), (5, 2));
    assert_eq!(
        result.pending,
        [
            ExpiredRequest {
                after_round: 0,
                until_block_hash: [2; 32]
            },
            ExpiredRequest {
                after_round: u64::MAX,
                until_block_hash: [5; 32]
            },
        ]
    );
    assert_eq!(
        book,
        [
            ([1; 32], before[&[1; 32]].clone()),
            ([4; 32], before[&[4; 32]].clone())
        ]
        .into()
    );
    assert!(complete(&mut book, [3; 32], (DAY, 61, 0)).is_none());
}

#[test]
fn retry_at_equality_resets_the_request_clock() {
    let mut book = RequestBook::new();
    assert!(submit(&mut book, 1, (DAY, 0, 0), 10));
    assert!(complete(&mut book, [1; 32], (DAY, 29, 4)).is_some());
    assert!(!submit(&mut book, 1, (DAY, 30, 3), 11));
    assert!(submit(&mut book, 1, (DAY, 30, 4), 12));
    let mut last = Some((0, 0, 0));
    let report = prune_if_due(&mut book, &mut last, (DAY, 60, 4)).unwrap();
    assert_eq!(
        (report.before, report.after, report.pending.len()),
        (1, 1, 0)
    );
    assert_eq!(book[&[1; 32]].word, 12);
    let saved = book.clone();
    assert_eq!(prune_if_due(&mut book, &mut last, (DAY, 1, 0)), None);
    assert_eq!(book, saved);
    assert_eq!(last, Some((DAY, 60, 4)));
}

#[test]
fn empty_sweep_advances_the_gate_across_new_year() {
    let mut book = RequestBook::new();
    let mut last = None;
    let end = (0xfcf6dd, 86_399, 1_000_000_007);
    let next = 0xfd0016;
    let report = prune_if_due(&mut book, &mut last, end).unwrap();
    assert_eq!((report.before, report.after), (0, 0));
    assert_eq!(prune_if_due(&mut book, &mut last, (next, 59, 7)), None);
    assert_eq!(last, Some(end));
    assert!(prune_if_due(&mut book, &mut last, (next, 59, 8)).is_some());
    assert_eq!(last, Some((next, 59, 8)));
    for nanos in [6, 7, 8] {
        assert!(submit(&mut book, 2, end, 19));
        let mut gate = None;
        let report = prune_if_due(&mut book, &mut gate, (next, 29, nanos)).unwrap();
        assert_eq!(report.pending.len(), usize::from(nanos > 7));
        book.clear();
    }
}

#[test]
fn upper_date_overflow_keeps_both_deadlines_closed() {
    let mut book = RequestBook::new();
    let last_minute = (PACKED_DATE_TIME_MAX.0, 86_399, 0);
    assert!(submit(&mut book, 3, last_minute, 42));
    let mut last = Some(last_minute);
    assert_eq!(
        prune_if_due(&mut book, &mut last, PACKED_DATE_TIME_MAX),
        None
    );
    assert_eq!(last, Some(last_minute));
    let report = prune_if_due(&mut book, &mut None, PACKED_DATE_TIME_MAX).unwrap();
    assert_eq!(report.after, 1);
    assert_eq!(book[&[3; 32]].word, 42);
}

/// The four-row corpus in the original static relations covers all
/// combinations of retained/expired and completed/pending.
#[test]
fn every_four_request_partition_preserves_the_survivors_and_report_order() {
    for mask in 0u16..256 {
        let mut book = RequestBook::new();
        let mut shown = Vec::new();
        let mut kept = RequestBook::new();
        for i in (0u8..4).rev() {
            let case = (mask >> (2 * i)) & 3;
            let hash = [i; 32];
            let word = 100 + u64::from(i);
            assert!(submit(
                &mut book,
                i,
                (DAY, 0, if case < 2 { 4 } else { 2 }),
                word
            ));
            if case & 1 == 0 {
                complete(&mut book, hash, (DAY, 1, 0)).unwrap();
            }
            if case < 2 {
                kept.insert(hash, book[&hash].clone());
            } else if case == 3 {
                shown.push(ExpiredRequest {
                    after_round: word,
                    until_block_hash: hash,
                });
            }
        }
        shown.reverse();
        let report = prune_if_due(&mut book, &mut None, (DAY, 30, 3)).unwrap();
        assert_eq!(book, kept, "inputs {mask:#x}");
        assert_eq!(
            report,
            PruneReport {
                before: 4,
                after: kept.len(),
                pending: shown
            },
            "inputs {mask:#x}"
        );
    }
}
