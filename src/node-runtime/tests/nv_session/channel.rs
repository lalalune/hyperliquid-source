//! Compare NV sender, queued delivery, lag, wake replacement and both
//! shutdown directions with the original single-receiver call sites.
use super::*;
use node_runtime::peer_sync::{NvReadError, NvReceiver};
use std::{
    sync::Arc,
    task::{Context as Task, Poll, Wake, Waker},
};

const SCRIPTS: &str =
    include_str!("../../../../research/work-items/RE-012-node115-gossip-nv-channel/decisions.tsv");

struct Notice(usize, Arc<Mutex<Vec<String>>>);

impl Wake for Notice {
    fn wake(self: Arc<Self>) {
        self.1.lock().unwrap().push(format!("wake{}", self.0));
    }
}

fn snapshot() -> Mutex<NvExecution<()>> {
    Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: (),
    })
}

fn message(kind: u8, index: u64) -> ReplayPayload {
    if kind == b't' {
        return ReplayPayload::Tx(index.to_le_bytes().to_vec());
    }
    let body = bytes(BODIES.lines().next().unwrap());
    let ReplayPayload::Block { mut block, .. } = decode_replay_payload_prefix(&body, 10_000_000)
        .result
        .unwrap()
    else {
        unreachable!()
    };
    let mut id = [0; 32];
    id[..8].copy_from_slice(&index.to_le_bytes());
    block.header.hashes = vec![id];
    ReplayPayload::Block {
        block,
        attachments: (kind == b'a').then(Vec::new),
    }
}

#[test]
fn scheduled_polls_match_reported_losses_and_wake_targets() {
    let state = snapshot();
    let mut count = 0;
    for line in SCRIPTS.lines() {
        let (script, expected) = line.split_once('\t').unwrap();
        let trace = Arc::new(Mutex::new(Vec::new()));
        let record = |s: String| trace.lock().unwrap().push(s);
        let tasks = [1, 2].map(|id| Arc::new(Notice(id, trace.clone())));
        let wakers = tasks.clone().map(Waker::from);
        let mut stream = NvStream::new(41);
        let (sender, receiver) = stream.start_channel([3, 11]);
        let mut sender = Some(sender);
        let mut receiver = Some(receiver);
        let mut index = 0u64;
        for command in script.split_whitespace() {
            let op = command.as_bytes()[0];
            let repeats = command[1..].parse::<usize>().unwrap_or(1);
            for _ in 0..repeats {
                match op {
                    b'c' => drop(sender.take().unwrap()),
                    b'x' => drop(receiver.take().unwrap()),
                    b't' | b'a' | b'b' => {
                        let outcome = sender.as_ref().unwrap().send(message(op, index));
                        if receiver.is_none() {
                            let err = outcome.unwrap_err();
                            assert_eq!(err.to_string(), "client block receiver closed");
                            record("rejected".into());
                        } else {
                            outcome.unwrap();
                        }
                        index += 1;
                    }
                    b'p' | b'q' => {
                        let id = usize::from(op == b'q');
                        let mut task = Task::from_waker(&wakers[id]);
                        let before = tasks.each_ref().map(Arc::strong_count);
                        let next = receiver.as_mut().unwrap().poll_input(
                            &mut task,
                            |n| record(format!("lost{n}")),
                            |tx| {
                                let id = u64::from_le_bytes(tx.as_bytes().try_into().unwrap());
                                record(format!("row{id}"));
                                true
                            },
                        );
                        match next {
                            Poll::Pending => {
                                let after = tasks.each_ref().map(Arc::strong_count);
                                if after[id] > before[id] {
                                    record(format!("clone{}", id + 1));
                                }
                                if after[1 - id] < before[1 - id] {
                                    record(format!("drop{}", 2 - id));
                                }
                                assert_eq!(after[id], 3);
                                assert_eq!(after[1 - id], 2);
                                record("pending".into());
                            }
                            Poll::Ready(None) => {
                                record("closed".into());
                                record(format!("delay{}", NvReceiver::RECONNECT_DELAY.as_nanos()));
                            }
                            Poll::Ready(Some(Ok(NvInput::Transaction { sent: true, .. }))) => {}
                            Poll::Ready(Some(Ok(NvInput::Block(replay)))) => {
                                let output = replay
                                    .step::<_, ()>(
                                        |_, _, _| panic!("gap"),
                                        &state,
                                        &mut NoProof,
                                        |_, _, _| panic!("proof"),
                                    )
                                    .unwrap();
                                let got = match output {
                                    ControlFlow::Break(ReplayOutcome::MissingAttachment(key)) => {
                                        u64::from_le_bytes(key[..8].try_into().unwrap())
                                    }
                                    // Explicit attachments occur only at the end.
                                    ControlFlow::Break(ReplayOutcome::Received) => index - 1,
                                    _ => panic!("{script}"),
                                };
                                record(format!("row{got}"));
                            }
                            _ => panic!("{script}"),
                        }
                    }
                    _ => panic!("{script}"),
                }
            }
        }
        assert_eq!(tasks.each_ref().map(Arc::strong_count), [2, 2]);
        assert_eq!(trace.lock().unwrap().join(","), expected, "{script}");
        count += 1;
    }
    assert_eq!(count, 179);
}

#[test]
fn another_overwrite_during_the_warning_is_reported_before_delivery() {
    let mut stream = NvStream::new(41);
    let (tx, mut rx) = stream.start_channel([3, 11]);
    for i in 0..1028 {
        tx.send(message(b't', i)).unwrap();
    }
    let mut losses = vec![];
    let result = rx.poll_input(
        &mut Task::from_waker(Waker::noop()),
        |n| {
            losses.push(n);
            if losses.len() == 1 {
                tx.send(message(b't', 1028)).unwrap();
            }
        },
        |msg| {
            assert_eq!(msg.as_bytes(), 5u64.to_le_bytes());
            false
        },
    );
    assert!(matches!(
        result,
        Poll::Ready(Some(Ok(NvInput::Transaction { sent: false, .. })))
    ));
    assert_eq!(losses, vec![4, 1]);
}

#[test]
fn live_reader_failure_drains_transactions_and_block_before_reconnect() {
    let frames: Vec<_> = BODIES.lines().map(bytes).collect();
    let (peer, worker) = connect(
        [
            frames[7].clone(),
            frames[8].clone(),
            frames[6].clone(),
            vec![2],
        ]
        .into_iter(),
    );
    let mut stream = NvStream::new(41);
    let (tx, mut rx) = stream.start_channel([3, 11]);
    let events = Arc::new(Mutex::new(vec![]));
    let waker = Waker::from(Arc::new(Notice(1, events.clone())));
    let mut task = Task::from_waker(&waker);
    assert!(
        rx.poll_input(&mut task, |_| panic!(), |_| panic!())
            .is_pending()
    );
    let reader = thread::spawn(move || tx.forward(peer));
    assert!(matches!(
        reader.join().unwrap(),
        Err(NvReadError::Frame(TcpError::BincodeDecode(_)))
    ));
    worker.join().unwrap();
    assert_eq!(*events.lock().unwrap(), vec!["wake1"]);
    for _ in 0..2 {
        assert!(matches!(
            rx.poll_input(&mut task, |_| panic!(), |_| false),
            Poll::Ready(Some(Ok(NvInput::Transaction { sent: false, .. })))
        ));
    }
    let Poll::Ready(Some(Ok(NvInput::Block(replay)))) =
        rx.poll_input(&mut task, |_| panic!(), |_| panic!())
    else {
        panic!("block")
    };
    assert!(matches!(
        replay.step::<_, ()>(
            |_, _, _| panic!("gap"),
            &snapshot(),
            &mut NoProof,
            |_, _, _| panic!("proof")
        ),
        Ok(ControlFlow::Break(ReplayOutcome::Received))
    ));
    assert!(matches!(
        rx.poll_input(&mut task, |_| panic!(), |_| panic!()),
        Poll::Ready(None)
    ));
    drop(rx);
    assert_eq!((stream.pending(), stream.last_send_round()), (1, 41));
    let block = decode_replay_payload_prefix(&frames[6], 10_000_000)
        .result
        .unwrap();
    let (tx, mut next) = stream.start_channel([3, 11]);
    tx.send(block).unwrap();
    let Poll::Ready(Some(Ok(NvInput::Block(replay)))) =
        next.poll_input(&mut task, |_| panic!(), |_| panic!())
    else {
        panic!("block")
    };
    assert!(matches!(
        replay.step::<_, ()>(
            |_, _, _| panic!("gap"),
            &snapshot(),
            &mut NoProof,
            |_, _, _| panic!("proof")
        ),
        Ok(ControlFlow::Break(ReplayOutcome::MissingAttachment(_)))
    ));
    drop(next);
    assert_eq!((stream.pending(), stream.last_send_round()), (0, 41));
}
