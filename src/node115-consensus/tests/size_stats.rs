//! End-of-step mempool sizes in Linux #115, before request pruning.
use node115_consensus::{
    round_progression::{PACKED_DATE_TIME_MAX, PackedDateTime},
    voting::{
        BatchMeta, HotStuffVoteState, PendingBlockHeader,
        request::{
            prune_if_due,
            state::{RequestBook, complete},
            timed_requests,
        },
        size_stats::{MempoolSizeStats, MissingArrival},
    },
};

const DAY: i32 = 0xfd55ea;

fn local(state: &mut HotStuffVoteState, id: u8, arrival: Option<PackedDateTime>) {
    state.local_tx_sizes.insert([id; 32], u64::from(id));
    state.batch_meta.insert(
        [id; 32],
        BatchMeta {
            nonce: 0,
            broadcaster: [id; 20],
            arrival,
            weight: u64::MAX,
            fast_path: None,
            secondary_eligible: false,
        },
    );
}

#[test]
fn empty_first_step_and_strict_boundary() {
    let vote = HotStuffVoteState::default();
    let requests = RequestBook::new();
    for prior in [None, Some((0, 99, 19))] {
        let mut last = prior;
        let now = (DAY, 400, 75);
        assert_eq!(
            vote.size_stats_if_due(&requests, &mut last, now),
            Ok(Some(MempoolSizeStats::default()))
        );
        for t in [(DAY, 399, 99), (DAY, 460, 74), (DAY, 460, 75)] {
            assert_eq!(vote.size_stats_if_due(&requests, &mut last, t), Ok(None));
            assert_eq!(last, Some(now));
        }
        let sent = (DAY, 460, 76);
        assert_eq!(
            vote.size_stats_if_due(&requests, &mut last, sent),
            Ok(Some(MempoolSizeStats::default()))
        );
        assert_eq!(last, Some(sent));
    }
}

#[test]
fn six_counts_precede_independent_request_cleanup() {
    let mut vote = HotStuffVoteState::default();
    let mut requests = RequestBook::new();
    let mut actions = Vec::new();
    let start = (DAY, 1, 0);
    for i in 0..6u8 {
        (timed_requests(&mut requests, &mut actions, start, 100).decide)([i; 32], 5).unwrap();
    }
    complete(&mut requests, [2; 32], (DAY, 60, 0)).unwrap();
    vote.excluded_batches.insert([20; 32]);
    local(&mut vote, 10, Some((DAY, 46, 0)));
    local(&mut vote, 11, Some((DAY, 40, 1)));
    for i in 0..3u8 {
        vote.fallback_tx_sizes.insert([30 + i; 32], 0);
    }
    for i in 0..4u8 {
        let hash = [40 + i; 32];
        vote.pending_blocks.insert(
            hash,
            PendingBlockHeader {
                block_hash: hash,
                parent_hash: [0; 32],
                parent_round: 0,
                block_round: u64::from(i) + 1,
                validator_set_round: 0,
                time: start,
                tx_hashes: vec![],
            },
        );
    }
    for i in 0..5u8 {
        vote.certified_blocks.insert(u64::from(i), [50 + i; 32]);
    }
    let mut report_at = Some(start);
    let mut sweep_at = Some(start);
    let now = (DAY, 61, 1);
    let stats = vote
        .size_stats_if_due(&requests, &mut report_at, now)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            stats.committed_tx_hashes,
            stats.proposable_txs,
            stats.unproposable_txs,
            stats.blocks,
            stats.certified_hashes,
            stats.rpc_requests
        ),
        (1, 2, 3, 4, 5, 6)
    );
    assert_eq!(
        stats.arrivals.iter().map(|(h, _)| h[0]).collect::<Vec<_>>(),
        [11, 10]
    );
    assert_eq!(requests.len(), 6);
    assert_eq!(sweep_at, Some(start));
    let sweep = prune_if_due(&mut requests, &mut sweep_at, now).unwrap();
    assert_eq!((sweep.before, sweep.after, sweep.pending.len()), (6, 0, 5));
    assert_eq!(stats.rpc_requests, 6);
    assert_eq!(
        vote.size_stats_if_due(&requests, &mut report_at, now),
        Ok(None)
    );
    let next = vote
        .size_stats_if_due(&requests, &mut report_at, (DAY, 122, 0))
        .unwrap()
        .unwrap();
    assert_eq!(next.rpc_requests, 0);
}

#[test]
fn order_is_stable_across_both_sort_paths() {
    for n in [1u8, 2, 3, 19, 20, 21, 22, 63, 64, 65, 128] {
        let mut vote = HotStuffVoteState::default();
        for i in (0..n).rev() {
            local(&mut vote, i, Some((DAY, 300, u32::from(i % 3))));
        }
        let stats = vote
            .size_stats_if_due(&RequestBook::new(), &mut None, (DAY, 302, 0))
            .unwrap()
            .unwrap();
        let expected: Vec<_> = (0..3)
            .flat_map(|slot| (0..n).filter(move |i| i % 3 == slot))
            .collect();
        assert_eq!(stats.proposable_txs, usize::from(n));
        assert_eq!(
            stats
                .arrivals
                .iter()
                .map(|(key, _)| key[0])
                .collect::<Vec<_>>(),
            expected
        );
        for (key, arrival) in stats.arrivals {
            assert!(std::ptr::eq(
                key,
                vote.local_tx_sizes.get_key_value(key).unwrap().0
            ));
            assert!(std::ptr::eq(
                arrival,
                vote.batch_meta[key].arrival.as_ref().unwrap()
            ));
        }
    }
}

#[test]
fn prior_day_and_leap_second_are_handled_by_the_existing_clock() {
    let vote = HotStuffVoteState::default();
    let requests = RequestBook::new();
    for stamp in [(DAY, 86_399, 5), (DAY, 86_399, 1_000_000_005)] {
        let mut last = Some(stamp);
        assert_eq!(
            vote.size_stats_if_due(&requests, &mut last, (DAY + 16, 59, 5)),
            Ok(None)
        );
        assert!(
            vote.size_stats_if_due(&requests, &mut last, (DAY + 16, 59, 6))
                .unwrap()
                .is_some()
        );
    }
    let mut last = Some(PACKED_DATE_TIME_MAX);
    assert_eq!(
        vote.size_stats_if_due(&requests, &mut last, PACKED_DATE_TIME_MAX),
        Ok(None)
    );
}

#[test]
fn partial_state_has_no_fabricated_arrival() {
    let mut state = HotStuffVoteState::default();
    let requests = RequestBook::new();
    let mut last = Some((DAY, 0, 0));
    state.local_tx_sizes.insert([9; 32], 0);
    assert_eq!(
        state.size_stats_if_due(&requests, &mut last, (DAY, 60, 0)),
        Ok(None)
    );
    let due = (DAY, 60, 1);
    assert_eq!(
        state.size_stats_if_due(&requests, &mut last, due),
        Err(MissingArrival([9; 32]))
    );
    local(&mut state, 9, None);
    assert_eq!(
        state.size_stats_if_due(&requests, &mut last, due),
        Err(MissingArrival([9; 32]))
    );
    assert_eq!(last, Some((DAY, 0, 0)));
    local(&mut state, 9, Some((DAY, 0, 0)));
    assert_eq!(
        state
            .size_stats_if_due(&requests, &mut last, due)
            .unwrap()
            .unwrap()
            .arrivals
            .len(),
        1
    );
}
