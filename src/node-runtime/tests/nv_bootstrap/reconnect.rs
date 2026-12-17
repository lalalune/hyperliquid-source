use super::*;
use node_runtime::{
    SharedStreamMsg,
    gossip_rpc::wire::ReplayPayload,
    peer_sync::{NvDisconnect, NvForwardIo, NvInputError, NvReadError, ReplayInbox, ReplayInput},
};
use std::{
    cell::Cell,
    future::{poll_fn, ready},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as PollContext, Poll, Wake, Waker},
};

const PEER: Ipv4Addr = Ipv4Addr::LOCALHOST;
const CASES: &str = include_str!(
    "../../../../research/work-items/RE-012-node115-gossip-nv-reconnect/decisions.tsv"
);

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl NvForwardIo<u8> for Sink<'_> {
    fn lagged(&mut self, peer: Ipv4Addr, dropped: u64) {
        assert_eq!(peer, PEER);
        self.lost += dropped;
    }
    fn send_tx(&mut self, tx: SharedStreamMsg) -> bool {
        self.transactions += 1;
        self.replay
            .as_ref()
            .is_some_and(|sender| sender.send_tx(tx))
    }
    fn disconnected(&mut self, peer: Ipv4Addr, error: Option<&NvStreamError<u8>>) {
        assert_eq!(peer, PEER);
        assert!(self.disconnected.is_none());
        use NvStreamError::{Node, Verification};
        self.disconnected = Some(match error {
            None => 68,
            Some(Node(NodeError::NvStreamClientBlockSend(_))) => 57,
            Some(Node(NodeError::ClientBlockParentRound { .. })) => 48,
            Some(Node(NodeError::QueryClientBlockRange { .. })) => 50,
            Some(Node(NodeError::GossipRpc(_))) => 47,
            Some(Node(NodeError::Gossip(_))) => 46,
            Some(Verification(ClientBatchError::SignedBlock(code))) => *code,
            other => panic!("{other:?}"),
        });
    }
}

fn message(row: &Client, explicit: bool) -> ReplayPayload {
    ReplayPayload::Block {
        block: Box::new(row.block.clone()),
        attachments: explicit.then(|| row.attachments.clone()),
    }
}

#[test]
fn receiver_exit_and_suspensions_follow_the_worker() {
    let bodies = bodies();
    let source: Vec<_> = TABLE.lines().skip(1).collect();
    let mut observed = 0;
    for line in CASES.lines().skip(1) {
        let d: Vec<_> = line.split('\t').collect();
        let i = number(d[0]);
        let c: Vec<_> = source[i].split('\t').collect();
        let rows = &bodies[number(c[0])];
        let live = rows.last().unwrap();
        let address = live.block.header.address;
        let state = execution(address);
        let mut stream = NvStream::new(c[1].parse().unwrap());
        let (sender, receiver) = stream.start_channel([3, 11]);
        sender.send(message(live, c[4] == "present")).unwrap();
        let sender = (d[1] == "0").then_some(sender);
        let (replay, mut inbox) = ReplayInbox::channel();
        let mut io = Sink {
            stop: c[5],
            replay: Some(replay),
            ..Sink::default()
        };
        let mut replies = c[3].split(',');
        let mut cursor = 0;
        let mut queries = vec![];
        let reconnect = d[4] != "stop";
        let armed = Cell::new(false);
        let mut accepted = false;
        let ticks = Cell::new(number(d[3]));
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let events: Vec<_> = d[10].split(',').collect();
        let exit = {
            let mut task = pin!(receiver.forward(
                PEER,
                &state,
                &mut io,
                async |ip, first, last, timeout| {
                    assert_eq!((ip, timeout), (PEER, Duration::from_secs(300)));
                    assert!(state.try_lock().is_ok());
                    queries.push(format!("{first}:{last}"));
                    Ok(match replies.next().unwrap() {
                        "peer" | "other" => BootstrapReply::Rejected,
                        "rpc" => return Err(NodeError::GossipRpc("request failed".into())),
                        "timeout" => BootstrapReply::Timeout("expired".into()),
                        n => {
                            let start = cursor;
                            cursor += number(n);
                            assert!(cursor < rows.len());
                            BootstrapReply::Blocks(rows[start..cursor].to_vec())
                        }
                    })
                },
                |batch, last, snapshot| {
                    assert!(state.try_lock().is_err());
                    verify_client_batch(
                        batch,
                        last,
                        &snapshot.context,
                        &snapshot.history,
                        &Votes(address),
                        |_, sig, _| {
                            if c[5] == format!("sig{}", sig[0]) {
                                Err(1)
                            } else {
                                Ok(())
                            }
                        },
                    )
                },
                |duration| {
                    assert!(reconnect && !armed.replace(true));
                    assert_eq!(duration, Duration::from_millis(100));
                    poll_fn(|_| match ticks.get() {
                        0 => Poll::Ready(()),
                        n => {
                            ticks.set(n - 1);
                            Poll::Pending
                        }
                    })
                },
            ));
            let mut cx = PollContext::from_waker(&waker);
            for event in events.iter().filter(|s| s.starts_with("state")) {
                assert!(task.as_mut().poll(&mut cx).is_pending(), "case {i}");
                let waiting = *event == "state7";
                assert_eq!(armed.get(), waiting);
                assert_eq!(wakes.0.swap(0, Ordering::SeqCst), usize::from(!waiting));
                if waiting
                    && let Some(sender) = &sender
                    && !accepted
                {
                    sender.send(ReplayPayload::Tx(vec![1])).unwrap();
                    accepted = true;
                }
            }
            let Poll::Ready(result) = task.as_mut().poll(&mut cx) else {
                panic!("case {i}")
            };
            result.unwrap()
        };
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        assert_eq!(armed.get(), reconnect);
        assert_eq!(
            exit,
            if reconnect {
                NvDisconnect::Reconnect
            } else {
                NvDisconnect::ClientBlockSend
            }
        );
        assert_eq!(accepted, events.contains(&"accepted"));
        if let Some(sender) = sender {
            assert!(matches!(
                sender.send(ReplayPayload::Tx(vec![])),
                Err(NvReadError::ReceiverClosed)
            ));
        }
        assert!(events.contains(&format!("tag{}", io.disconnected.unwrap()).as_str()));
        assert_eq!(io.transactions, 0);
        assert_eq!(queries.join(","), d[5].trim_matches('-'));
        let sent: Vec<_> = indices(d[7]).iter().map(|&j| rows[j].clone()).collect();
        drop(io.replay.take());
        assert_eq!(inbox.pending(), sent.len());
        for expected in sent {
            let Some(ReplayInput::Block(row)) = inbox.blocking_recv() else {
                panic!("case {i}")
            };
            assert_eq!(*row, expected, "case {i}");
        }
        assert!(inbox.blocking_recv().is_none());
        assert_eq!(stream.pending(), indices(d[8]).len());
        assert_eq!(stream.last_send_round(), d[9].parse::<u64>().unwrap());
        observed += 1;
    }
    assert_eq!(observed, 611);
}

#[test]
fn assertions_stop_before_disconnection_or_delay() {
    let bodies = bodies();
    let fields: Vec<_> = TABLE
        .lines()
        .find(|l| l.contains("\tspan\t"))
        .unwrap()
        .split('\t')
        .collect();
    let row = bodies[number(fields[0])].last().unwrap();
    let state = execution(row.block.header.address);
    for expected in [[3, 11], [3, 12]] {
        let mut stream = NvStream::new(fields[1].parse().unwrap());
        let (sender, receiver) = stream.start_channel(expected);
        sender.send(message(row, true)).unwrap();
        let mut io = Sink::default();
        let result = {
            let mut task = pin!(receiver.forward(
                PEER,
                &state,
                &mut io,
                async |_, _, _, _| panic!("unexpected query"),
                |_, _, _| panic!("unexpected proof"),
                |_| -> std::future::Ready<()> { panic!("unexpected delay") },
            ));
            task.as_mut()
                .poll(&mut PollContext::from_waker(Waker::noop()))
        };
        match result {
            Poll::Ready(Err(NvInputError::Span(exit))) => {
                assert_eq!(expected, [3, 11]);
                assert!(exit.target - exit.first > 30_000);
            }
            Poll::Ready(Err(NvInputError::Hardfork {
                incoming,
                expected: observed,
            })) => {
                assert_eq!(incoming, [3, 11]);
                assert_eq!(observed, expected);
                assert_ne!(incoming, observed);
            }
            other => panic!("{other:?}"),
        }
        assert!(io.disconnected.is_none());
        assert!(matches!(
            sender.send(message(row, true)),
            Err(NvReadError::ReceiverClosed)
        ));
    }
}

#[test]
fn failed_tx_still_yields_after_overflow_and_cancel_closes_the_receiver() {
    let state = execution([0; 20]);
    let mut stream = NvStream::new(41);
    let mut io = Sink::default();
    let (sender, receiver) = stream.start_channel([3, 11]);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = PollContext::from_waker(&waker);
    {
        let mut task = pin!(receiver.forward(
            PEER,
            &state,
            &mut io,
            async |_, _, _, _| panic!("unexpected query"),
            |_, _, _| panic!("unexpected proof"),
            |_| ready(()),
        ));
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        for i in 0..1031u64 {
            sender
                .send(ReplayPayload::Tx(i.to_le_bytes().to_vec()))
                .unwrap();
        }
        assert_eq!(wakes.0.swap(0, Ordering::SeqCst), 1);
        for _ in 0..4 {
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(wakes.0.swap(0, Ordering::SeqCst), 1);
        }
    }
    assert_eq!((io.lost, io.transactions), (7, 4));
    assert!(io.disconnected.is_none());
    assert!(matches!(
        sender.send(ReplayPayload::Tx(vec![])),
        Err(NvReadError::ReceiverClosed)
    ));
}
