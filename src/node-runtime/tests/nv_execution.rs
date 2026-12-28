use node_runtime::peer_sync::{NvExecution, NvExecutionUpdate, NvProposers};
use node115_nested_certificate_decision::{
    Context,
    history::{Rounds, StakeHistory},
    stake::{StakeMap, StakeSet},
};
use std::{
    future::Future,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context as Cx, Poll, Waker},
};

type State = NvExecution<NvProposers>;
type History = Vec<(u64, u64)>;
type Row = (History, History, u64);
type Query = (u64, Vec<u64>, u64);
type Case = (Row, Vec<Row>, usize, usize, Vec<Row>, Vec<Query>);
const CASES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-execution/cases.jsonl");

fn key(token: u64) -> [u8; 20] {
    let mut k = [0; 20];
    k[..8].copy_from_slice(&token.to_le_bytes());
    k
}

fn stake(token: u64) -> StakeSet {
    StakeSet {
        stakes: StakeMap::tree([(key(token), 1)]),
        validators: [key(token + 0x10000)].into(),
        validator_count: 1,
    }
}

fn update((jailed, stakes, execution): &Row) -> NvExecutionUpdate {
    NvExecutionUpdate {
        jailed: jailed.iter().map(|&(r, v)| (r, [key(v)].into())).collect(),
        stakes: stakes.iter().map(|&(r, v)| (r, stake(v))).collect(),
        execution: *execution,
    }
}

fn state(init: &Row, head: usize) -> State {
    let source = update(init);
    let mut rows = vec![(42, stake(12345)); 80];
    for (i, pair) in source.stakes.into_iter().enumerate() {
        rows[(head + i) % 80] = pair;
    }
    State {
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.65_f64.to_bits(),
        },
        proposers: NvProposers {
            jailed: source.jailed.into_iter().collect(),
            base: 3,
            extra_members: [key(999)].into(),
        },
        history: StakeHistory::new(
            Rounds::ring(rows, head, init.1.len()).unwrap(),
            5,
            init.2,
            7,
        ),
    }
}

fn check(state: &State, expected: &Row) {
    let row = update(expected);
    assert_eq!(state.proposers.jailed, row.jailed.into_iter().collect());
    assert_eq!(state.history.rounds, Rounds::tree(row.stakes));
    assert_eq!(state.history.execution, row.execution);
    assert_eq!(state.proposers.extra_members, [key(999)].into());
    assert_eq!(
        (
            state.proposers.base,
            state.history.base,
            state.history.warnings.get()
        ),
        (3, 5, 7)
    );
    assert_eq!(state.context.pair, [3, 11]);
    assert_eq!(state.context.quorum_fraction_bits, 0.65_f64.to_bits());
}

#[test]
fn snapshots_follow_every_published_update_across_pending_and_close() {
    assert_eq!(CASES.lines().count(), 41);
    for line in CASES.lines() {
        let (init, rows, head, pause, steps, _): Case = serde_json::from_str(line).unwrap();
        let live = Mutex::new(state(&init, head));
        let mut polls = pause / 2;
        let mut n = 0;
        {
            let mut worker = pin!(State::apply_execution_state(&live, |_| {
                let state = live.try_lock().unwrap();
                if polls > 0 {
                    polls -= 1;
                    return Poll::Pending;
                }
                if n > 0 {
                    check(&state, &steps[n - 1]);
                }
                let next = rows.get(n).map(update);
                n += 1;
                Poll::Ready(next)
            }));
            let mut cx = Cx::from_waker(Waker::noop());
            for _ in 0..pause / 2 {
                assert!(worker.as_mut().poll(&mut cx).is_pending());
                assert_eq!(live.try_lock().unwrap().history.execution, init.2);
            }
            assert!(worker.as_mut().poll(&mut cx).is_ready());
        }
        assert_eq!(n, rows.len() + 1);
        assert_eq!(steps.len(), rows.len());
        if rows.is_empty() {
            assert!(matches!(
                live.lock().unwrap().history.rounds,
                Rounds::Ring { .. }
            ));
        }
    }
}

#[test]
fn named_and_unnamed_workers_share_state_through_receiver_close() {
    for named in [true, false] {
        let live = Arc::new(Mutex::new(state(&(vec![], vec![], 0), 0)));
        let expected = (vec![(1, 12)], vec![(2, 34)], 56);
        let mut next = Some(update(&expected));
        let mut tasks = Vec::new();
        let mut names = Vec::new();
        State::launch(
            Arc::clone(&live),
            named,
            move |_| Poll::Ready(next.take()),
            |shared| {
                assert!(Arc::ptr_eq(&shared, &live));
                Box::pin(async move {
                    check(&shared.try_lock().unwrap(), &expected);
                })
            },
            |name, task| {
                names.push(name);
                tasks.push(task);
            },
        );
        assert_eq!(
            names,
            [
                named.then_some("nv_stream_apply_execution_state"),
                named.then_some("nv_stream_forward_client_blocks")
            ]
        );
        assert_eq!(live.try_lock().unwrap().history.execution, 0);
        for mut task in tasks {
            assert!(
                task.as_mut()
                    .poll(&mut Cx::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
        assert_eq!(Arc::strong_count(&live), 1);
    }
}

#[path = "nv_execution/publisher.rs"]
mod publisher;
#[path = "nv_execution/publication.rs"]
mod publication;
#[path = "nv_execution/ips.rs"]
mod ips;
#[path = "nv_execution/conversions.rs"]
mod conversions;
#[path = "nv_execution/nested.rs"]
mod nested;
